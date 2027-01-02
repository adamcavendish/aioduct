#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use http::{HeaderMap, StatusCode};

use crate::core::time::UnixTime;
use crate::error::AioductError;
use crate::http_date::parse_strict_http_date_at;

/// Configuration for automatic request retry with exponential backoff.
///
/// Retry applies to execution errors and response statuses before a final
/// response is selected. After selection, body reads, decoding, and library
/// processing (including eager cache pre-reading) do not re-enter retry, even
/// when they make `send()` return an error. A custom classifier is not consulted
/// for these errors. Returned streaming bodies are not retried or spliced.
#[derive(Clone)]
pub struct RetryConfig {
    /// Maximum number of retry attempts.
    pub max_retries: u32,
    /// Delay before the first retry.
    pub initial_backoff: Duration,
    /// Maximum delay between retries.
    pub max_backoff: Duration,
    /// Multiplier applied to backoff on each attempt.
    pub backoff_multiplier: f64,
    /// Whether to retry on default retryable HTTP statuses (see [`is_retryable_status`]).
    pub retry_on_status: bool,
    /// Optional budget limiting total retry rate.
    pub budget: Option<RetryBudget>,
    /// Optional custom classifier consulted before the built-in retry rules.
    pub(crate) classifier: Option<Classifier>,
}

type Classifier = Arc<dyn Fn(&RetryContext<'_>) -> RetryDecision + Send + Sync>;

impl std::fmt::Debug for RetryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryConfig")
            .field("max_retries", &self.max_retries)
            .field("initial_backoff", &self.initial_backoff)
            .field("max_backoff", &self.max_backoff)
            .field("backoff_multiplier", &self.backoff_multiplier)
            .field("retry_on_status", &self.retry_on_status)
            .field("budget", &self.budget)
            .field("classifier", &self.classifier.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// What produced a retry decision point: a response status or a transport error.
#[non_exhaustive]
#[derive(Debug)]
pub enum RetryOutcome<'a> {
    /// An attempt produced this response status before final selection.
    Status(StatusCode),
    /// Execution failed before a final response was selected.
    Error(&'a AioductError),
}

/// Context passed to a custom retry classifier.
///
/// Use the accessors to inspect what happened and decide whether to retry.
#[derive(Debug)]
pub struct RetryContext<'a> {
    outcome: RetryOutcome<'a>,
    method: &'a http::Method,
    attempt: u32,
    max_retries: u32,
}

impl<'a> RetryContext<'a> {
    /// What produced this decision point (a status or a transport error).
    pub fn outcome(&self) -> &RetryOutcome<'a> {
        &self.outcome
    }

    /// The request method (useful for idempotency-aware policies).
    pub fn method(&self) -> &http::Method {
        self.method
    }

    /// The zero-based index of the attempt that just finished.
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// The configured maximum number of retries.
    pub fn max_retries(&self) -> u32 {
        self.max_retries
    }
}

/// A custom classifier's decision for a single retry decision point.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Retry the request (subject to `max_retries` and any retry budget).
    Retry,
    /// Do not retry; return the response or error to the caller.
    DoNotRetry,
    /// Defer to the built-in classification rules.
    UseDefault,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(30),
            backoff_multiplier: 2.0,
            retry_on_status: true,
            budget: None,
            classifier: None,
        }
    }
}

impl RetryConfig {
    /// Set the maximum retry count.
    pub fn max_retries(mut self, n: u32) -> Self {
        self.max_retries = n;
        self
    }

    /// Set the initial backoff duration.
    pub fn initial_backoff(mut self, d: Duration) -> Self {
        self.initial_backoff = d;
        self
    }

    /// Set the maximum backoff duration.
    pub fn max_backoff(mut self, d: Duration) -> Self {
        self.max_backoff = d;
        self
    }

    /// Set the backoff multiplier. Must be finite and non-negative.
    ///
    /// # Panics
    /// Panics if `m` is NaN, infinite, or negative.
    pub fn backoff_multiplier(mut self, m: f64) -> Self {
        assert!(
            m.is_finite() && m >= 0.0,
            "backoff_multiplier must be finite and non-negative, got {m}"
        );
        self.backoff_multiplier = m;
        self
    }

    /// Enable or disable retry on default retryable HTTP statuses (see [`is_retryable_status`]).
    pub fn retry_on_status(mut self, enabled: bool) -> Self {
        self.retry_on_status = enabled;
        self
    }

    /// Attach a retry budget to limit the total retry rate.
    pub fn budget(mut self, budget: RetryBudget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Set a custom classifier consulted before the built-in retry rules.
    ///
    /// Only outcomes before final response selection are classified. Body
    /// reading, decoding, and processing errors after selection bypass this
    /// classifier, including errors encountered while pre-reading for cache.
    ///
    /// The closure receives a [`RetryContext`] describing the status or error,
    /// the request method, and the attempt counters. Return:
    /// - [`RetryDecision::Retry`] to retry (still bounded by [`max_retries`] and
    ///   any [`budget`]). This is an explicit opt-in, so it applies even to
    ///   non-idempotent methods.
    /// - [`RetryDecision::DoNotRetry`] to stop and return the response or error.
    /// - [`RetryDecision::UseDefault`] to defer to the built-in classification
    ///   (see [`is_retryable_status`] for the default status predicate).
    ///
    /// [`max_retries`]: Self::max_retries
    /// [`budget`]: Self::budget
    pub fn classify<F>(mut self, classifier: F) -> Self
    where
        F: Fn(&RetryContext<'_>) -> RetryDecision + Send + Sync + 'static,
    {
        self.classifier = Some(Arc::new(classifier));
        self
    }

    /// Evaluate the custom classifier for a status outcome, if one is set.
    pub(crate) fn classify_status(
        &self,
        status: StatusCode,
        method: &http::Method,
        attempt: u32,
    ) -> RetryDecision {
        match &self.classifier {
            Some(f) => f(&RetryContext {
                outcome: RetryOutcome::Status(status),
                method,
                attempt,
                max_retries: self.max_retries,
            }),
            None => RetryDecision::UseDefault,
        }
    }

    /// Evaluate the custom classifier for an error outcome, if one is set.
    pub(crate) fn classify_error(
        &self,
        error: &AioductError,
        method: &http::Method,
        attempt: u32,
    ) -> RetryDecision {
        match &self.classifier {
            Some(f) => f(&RetryContext {
                outcome: RetryOutcome::Error(error),
                method,
                attempt,
                max_retries: self.max_retries,
            }),
            None => RetryDecision::UseDefault,
        }
    }

    pub(crate) fn delay_for_attempt(&self, attempt: u32) -> Duration {
        if self.initial_backoff.is_zero() || self.max_backoff.is_zero() {
            return Duration::ZERO;
        }
        if attempt == 0 {
            return self.initial_backoff.min(self.max_backoff);
        }

        let mult = self.backoff_multiplier;
        if mult.is_nan() {
            return self.initial_backoff.min(self.max_backoff);
        }
        if mult <= 0.0 {
            return Duration::ZERO;
        }
        if mult.is_infinite() {
            return self.max_backoff;
        }
        if (mult - 1.0).abs() == 0.0 {
            return self.initial_backoff.min(self.max_backoff);
        }

        let factor = match i32::try_from(attempt) {
            Ok(exp) => mult.powi(exp),
            Err(_) => mult.powf(f64::from(attempt)),
        };
        if !factor.is_finite() {
            return self.max_backoff;
        }

        let secs = self.initial_backoff.as_secs_f64() * factor;
        let max_secs = self.max_backoff.as_secs_f64();
        if !secs.is_finite() || secs >= max_secs {
            return self.max_backoff;
        }
        if secs <= 0.0 {
            return Duration::ZERO;
        }

        Duration::try_from_secs_f64(secs)
            .unwrap_or(self.max_backoff)
            .min(self.max_backoff)
    }
}

pub(crate) fn is_retryable_error(err: &AioductError) -> bool {
    match err {
        AioductError::EndpointDiscovery { kind, .. } => kind.is_retryable(),
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        AioductError::Dns(error) => {
            crate::EndpointDiscoveryErrorKind::classify_dns(error).is_retryable()
        }
        AioductError::NoAvailableEndpoints { .. } => false,
        AioductError::Tls(tls) => tls.is_retryable_endpoint_io(),
        AioductError::Proxy(proxy) => proxy.is_retryable(),
        AioductError::HttpProtocol(protocol) => protocol.is_retryable(),
        #[cfg(feature = "wasi-p2")]
        AioductError::Wasi(wasi) => wasi.is_connection_failure(),
        AioductError::Io(_)
        | AioductError::Timeout
        | AioductError::ConnectTimeout
        | AioductError::ReadTimeout => true,
        AioductError::Context { source, .. } => is_retryable_error(source),
        _ => false,
    }
}

/// Returns `true` if `status` is in `aioduct`'s default retryable HTTP status set.
///
/// The default predicate matches `408 Request Timeout`, `425 Too Early`,
/// `429 Too Many Requests`, and all `5xx` server errors (`500..=599`). It
/// returns `false` for all other status codes, including `421 Misdirected
/// Request` (one-shot recovery for `421` applies only to coalesced HTTP/2 and
/// HTTP/3 connections, not as a status-only rule).
///
/// This function classifies the status code alone. Whether a request is
/// actually retried still depends on [`RetryConfig::retry_on_status`], HTTP
/// method idempotency, request body replayability, any custom
/// [`RetryConfig::classify`] callback, [`RetryConfig::max_retries`], and any
/// attached [`RetryBudget`]. Returning `true` for a final response therefore
/// does not imply that retries were configured, attempted, or exhausted.
///
/// # Examples
///
/// ```
/// use aioduct::StatusCode;
/// use aioduct::retry::is_retryable_status;
///
/// assert!(is_retryable_status(StatusCode::REQUEST_TIMEOUT));
/// assert!(is_retryable_status(StatusCode::TOO_EARLY));
/// assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
/// assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
/// assert!(!is_retryable_status(StatusCode::NOT_FOUND));
/// assert!(!is_retryable_status(StatusCode::MISDIRECTED_REQUEST));
/// ```
pub fn is_retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS
        )
}

pub(crate) fn is_idempotent(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::PUT
            | http::Method::DELETE
            | http::Method::OPTIONS
            | http::Method::TRACE
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParsedRetryAfter {
    /// RFC 9110 §10.2.3 `delay-seconds`, relative to response receipt.
    DelaySeconds(Duration),
    /// RFC 9110 §10.2.3 `HTTP-date`, converted to a remaining delay against
    /// the wall-clock timestamp sampled during parsing.
    HttpDateDelay(Duration),
}

impl ParsedRetryAfter {
    #[cfg(any(test, feature = "__fuzz"))]
    const fn delay(self) -> Duration {
        match self {
            Self::DelaySeconds(delay) | Self::HttpDateDelay(delay) => delay,
        }
    }
}

#[cfg(any(test, feature = "__fuzz"))]
fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    parse_retry_after_at(
        headers,
        UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
    )
}

#[cfg(any(test, feature = "__fuzz"))]
fn parse_retry_after_at(headers: &HeaderMap, now: UnixTime) -> Option<Duration> {
    parse_retry_after_kind_with(headers, || now).map(ParsedRetryAfter::delay)
}

pub(crate) fn parse_retry_after_kind_with(
    headers: &HeaderMap,
    wall_now: impl FnOnce() -> UnixTime,
) -> Option<ParsedRetryAfter> {
    let mut values = headers.get_all(http::header::RETRY_AFTER).iter();
    let value = values.next()?;
    // RFC 9110 §5.3 / §10.2.3: Retry-After is a singleton field (not a `#`
    // list rule). Reject ambiguous duplicate Retry-After header lines so the
    // caller falls back to configured backoff.
    if values.next().is_some() {
        return None;
    }

    let raw = value.to_str().ok()?;
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }

    //= references/rfc/rfc9110.txt#section-10.2.3
    //# The Retry-After field value can be either an HTTP-date or a number of
    //# seconds to delay after receiving the response.
    //#
    //#   Retry-After = HTTP-date / delay-seconds

    //= references/rfc/rfc9110.txt#section-10.2.3
    //# A delay-seconds value is a non-negative decimal integer, representing
    //# time in seconds.
    //#
    //#   delay-seconds  = 1*DIGIT
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
        return Some(ParsedRetryAfter::DelaySeconds(Duration::from_secs(secs)));
    }

    // RFC 9110 §10.2.3 / §5.6.7: HTTP-date. Past dates yield Duration::ZERO.
    let now = wall_now();
    let parsed = parse_strict_http_date_at(trimmed, now.seconds())?;
    Some(ParsedRetryAfter::HttpDateDelay(
        UnixTime::from_secs(parsed.unix_secs).saturating_duration_since(now),
    ))
}

/// A token-bucket retry budget that prevents retry storms.
///
/// Each successful request deposits tokens (up to a cap). Each retry attempt
/// withdraws one token. When the budget is exhausted, retries are suppressed
/// until more tokens accumulate.
#[derive(Debug, Clone)]
pub struct RetryBudget {
    inner: Arc<RetryBudgetInner>,
}

#[derive(Debug)]
struct RetryBudgetInner {
    tokens: AtomicU32,
    max_tokens: u32,
    deposit_amount: u32,
}

impl RetryBudget {
    /// Create a retry budget.
    ///
    /// - `max_tokens`: maximum tokens in the bucket (retry capacity).
    /// - `deposit_per_success`: tokens added per successful (non-retried) request.
    pub fn new(max_tokens: u32, deposit_per_success: u32) -> Self {
        Self {
            inner: Arc::new(RetryBudgetInner {
                tokens: AtomicU32::new(max_tokens),
                max_tokens,
                deposit_amount: deposit_per_success,
            }),
        }
    }

    /// Try to withdraw one retry token. Returns `true` if a retry is allowed.
    pub(crate) fn try_withdraw(&self) -> bool {
        self.inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                if current > 0 { Some(current - 1) } else { None }
            })
            .is_ok()
    }

    /// Deposit tokens after a successful request.
    pub(crate) fn deposit(&self) {
        let inner = &self.inner;
        inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                let new = current.saturating_add(inner.deposit_amount);
                Some(new.min(inner.max_tokens))
            })
            .ok();
    }

    /// Return one token for a retry reservation that was never dispatched.
    pub(crate) fn refund(&self) {
        let inner = &self.inner;
        inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(1).min(inner.max_tokens))
            })
            .ok();
    }

    /// Returns the current number of available tokens.
    pub fn available(&self) -> u32 {
        self.inner.tokens.load(Ordering::Relaxed)
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::time::{Duration, SystemTime};

    use http::HeaderMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzRetryAfterKind {
        DelaySeconds(Duration),
        HttpDateDelay(Duration),
    }

    pub fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
        super::parse_retry_after(headers)
    }

    pub fn parse_retry_after_at(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
        super::parse_retry_after_at(
            headers,
            crate::core::time::UnixTime::from_system_time_saturating(now),
        )
    }

    pub fn parse_retry_after_kind_with(
        headers: &HeaderMap,
        wall_now: impl FnOnce() -> SystemTime,
    ) -> Option<FuzzRetryAfterKind> {
        super::parse_retry_after_kind_with(headers, || {
            crate::core::time::UnixTime::from_system_time_saturating(wall_now())
        })
        .map(|parsed| match parsed {
            super::ParsedRetryAfter::DelaySeconds(delay) => FuzzRetryAfterKind::DelaySeconds(delay),
            super::ParsedRetryAfter::HttpDateDelay(delay) => {
                FuzzRetryAfterKind::HttpDateDelay(delay)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::http_date::parse_http_date;

    #[test]
    fn default_config_values() {
        let cfg = RetryConfig::default();
        assert_eq!(cfg.max_retries, 3);
        assert_eq!(cfg.initial_backoff, Duration::from_millis(100));
        assert_eq!(cfg.max_backoff, Duration::from_secs(30));
        assert!((cfg.backoff_multiplier - 2.0).abs() < f64::EPSILON);
        assert!(cfg.retry_on_status);
        assert!(cfg.budget.is_none());
        assert!(cfg.classifier.is_none());
    }

    #[test]
    fn classifier_status_overrides_default() {
        // A 404 is normally not retryable; the classifier forces a retry.
        let cfg = RetryConfig::default().classify(|ctx| match ctx.outcome() {
            RetryOutcome::Status(s) if *s == StatusCode::NOT_FOUND => RetryDecision::Retry,
            _ => RetryDecision::UseDefault,
        });
        assert_eq!(
            cfg.classify_status(StatusCode::NOT_FOUND, &http::Method::GET, 0),
            RetryDecision::Retry
        );
        // 500 falls through to UseDefault (built-in rules still apply).
        assert_eq!(
            cfg.classify_status(StatusCode::INTERNAL_SERVER_ERROR, &http::Method::GET, 0),
            RetryDecision::UseDefault
        );
    }

    #[test]
    fn classifier_can_suppress_default_retry() {
        // 503 is normally retryable; the classifier suppresses it.
        let cfg = RetryConfig::default().classify(|ctx| match ctx.outcome() {
            RetryOutcome::Status(s) if *s == StatusCode::SERVICE_UNAVAILABLE => {
                RetryDecision::DoNotRetry
            }
            _ => RetryDecision::UseDefault,
        });
        assert_eq!(
            cfg.classify_status(StatusCode::SERVICE_UNAVAILABLE, &http::Method::GET, 0),
            RetryDecision::DoNotRetry
        );
    }

    #[test]
    fn classifier_error_outcome_and_context() {
        let cfg = RetryConfig::default().classify(|ctx| {
            assert_eq!(ctx.method(), &http::Method::POST);
            assert_eq!(ctx.max_retries(), 3);
            match ctx.outcome() {
                RetryOutcome::Error(e) => {
                    if e.is_timeout() {
                        RetryDecision::DoNotRetry
                    } else {
                        RetryDecision::Retry
                    }
                }
                RetryOutcome::Status(_) => RetryDecision::UseDefault,
            }
        });
        assert_eq!(
            cfg.classify_error(&AioductError::Timeout, &http::Method::POST, 1),
            RetryDecision::DoNotRetry
        );
        assert_eq!(
            cfg.classify_error(
                &AioductError::BodyStream {
                    message: "boom".into(),
                },
                &http::Method::POST,
                1,
            ),
            RetryDecision::Retry
        );
    }

    #[test]
    fn no_classifier_defaults_to_use_default() {
        let cfg = RetryConfig::default();
        assert_eq!(
            cfg.classify_status(StatusCode::OK, &http::Method::GET, 0),
            RetryDecision::UseDefault
        );
        assert_eq!(
            cfg.classify_error(&AioductError::Timeout, &http::Method::GET, 0),
            RetryDecision::UseDefault
        );
    }

    #[test]
    fn builder_chain() {
        let cfg = RetryConfig::default()
            .max_retries(5)
            .initial_backoff(Duration::from_millis(200))
            .max_backoff(Duration::from_secs(60))
            .backoff_multiplier(3.0)
            .retry_on_status(false);
        assert_eq!(cfg.max_retries, 5);
        assert_eq!(cfg.initial_backoff, Duration::from_millis(200));
        assert_eq!(cfg.max_backoff, Duration::from_secs(60));
        assert!((cfg.backoff_multiplier - 3.0).abs() < f64::EPSILON);
        assert!(!cfg.retry_on_status);
    }

    #[test]
    fn delay_for_attempt_exponential() {
        let cfg = RetryConfig::default();
        assert_eq!(cfg.delay_for_attempt(0), Duration::from_millis(100));
        assert_eq!(cfg.delay_for_attempt(1), Duration::from_millis(200));
        assert_eq!(cfg.delay_for_attempt(2), Duration::from_millis(400));
        assert_eq!(cfg.delay_for_attempt(3), Duration::from_millis(800));
    }

    #[test]
    fn delay_capped_at_max_backoff() {
        let cfg = RetryConfig::default().max_backoff(Duration::from_millis(300));
        assert_eq!(cfg.delay_for_attempt(0), Duration::from_millis(100));
        assert_eq!(cfg.delay_for_attempt(1), Duration::from_millis(200));
        assert_eq!(cfg.delay_for_attempt(2), Duration::from_millis(300));
        assert_eq!(cfg.delay_for_attempt(10), Duration::from_millis(300));
    }

    #[test]
    fn is_retryable_for_io_hyper_timeout() {
        assert!(is_retryable_error(&AioductError::Timeout));
        assert!(is_retryable_error(&AioductError::Io(
            crate::error::IoError::new(std::io::ErrorKind::Other, "test")
        )));
    }

    #[test]
    fn not_retryable_for_status_and_invalid_url() {
        assert!(!is_retryable_error(&AioductError::Status(
            http::StatusCode::NOT_FOUND
        )));
        assert!(!is_retryable_error(&AioductError::InvalidUrl("bad".into())));
        assert!(!is_retryable_error(&AioductError::BodyStream {
            message: "misc".into(),
        }));
        #[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
        {
            use std::io::ErrorKind;

            use crate::dns::{
                DnsEncryptedProtocol, DnsError, DnsHttpKind, DnsQuicKind, DnsTlsKind, DnsWireKind,
                DnssecValidationKind,
            };

            let server = "127.0.0.1:53".parse().unwrap();
            let url: http::Uri = "https://service.example/".parse().unwrap();

            for retryable in [
                DnsError::TimedOut,
                DnsError::AllServersFailed {
                    last_server: server,
                    last_failure: Box::new(DnsError::Connect {
                        kind: ErrorKind::TimedOut,
                        os_code: None,
                        message: "connect timed out".to_owned(),
                    }),
                },
                DnsError::AllServersFailed {
                    last_server: server,
                    last_failure: Box::new(DnsError::Io {
                        kind: ErrorKind::ConnectionReset,
                        os_code: None,
                        message: "reset".to_owned(),
                    }),
                },
                DnsError::AllServersFailed {
                    last_server: server,
                    last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
                },
                DnsError::Http {
                    kind: DnsHttpKind::UnexpectedStatus { status: 503 },
                    message: "service unavailable".to_owned(),
                },
                DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
                    message: "goaway".to_owned(),
                },
                DnsError::Http {
                    kind: DnsHttpKind::TimedOut,
                    message: "HTTP/2 keep-alive ping timed out".to_owned(),
                },
                DnsError::Quic {
                    kind: DnsQuicKind::TimedOut,
                    message: "quic idle timeout".to_owned(),
                },
                DnsError::Quic {
                    kind: DnsQuicKind::StreamReset { code: 0x1 },
                    message: "DOQ_INTERNAL_ERROR".to_owned(),
                },
            ] {
                let err = AioductError::Dns(retryable);
                assert!(is_retryable_error(&err), "expected retryable: {err:?}");
                assert!(
                    is_retryable_error(&err.with_url(url.clone())),
                    "expected wrapped retryable"
                );
            }

            for permanent in [
                DnsError::Entropy {
                    os_code: None,
                    message: "csprng interrupted".to_owned(),
                },
                DnsError::NoNameServers,
                DnsError::InvalidServerTarget {
                    server: "0.0.0.0:53".parse().unwrap(),
                },
                DnsError::ForbiddenPlaintextPort {
                    protocol: DnsEncryptedProtocol::DoT,
                    port: 53,
                },
                DnsError::ForbiddenPlaintextPort {
                    protocol: DnsEncryptedProtocol::DoQ,
                    port: 53,
                },
                DnsError::Quic {
                    kind: DnsQuicKind::Protocol,
                    message: "protocol error".to_owned(),
                },
                DnsError::Wire(DnsWireKind::EmptyName),
                DnsError::DnssecValidation(DnssecValidationKind::SignatureVerificationFailed),
                DnsError::DnssecValidation(DnssecValidationKind::SignatureTimeInvalid),
                DnsError::Tls {
                    kind: DnsTlsKind::Certificate,
                    message: "bad cert".to_owned(),
                },
                DnsError::ServerRcode { rcode: 5 },
                DnsError::Io {
                    kind: ErrorKind::PermissionDenied,
                    os_code: None,
                    message: "denied".to_owned(),
                },
                DnsError::Http {
                    kind: DnsHttpKind::UnexpectedStatus { status: 400 },
                    message: "bad request".to_owned(),
                },
            ] {
                let err = AioductError::Dns(permanent);
                assert!(!is_retryable_error(&err), "expected permanent: {err:?}");
                assert!(
                    !is_retryable_error(&err.with_url(url.clone())),
                    "expected wrapped permanent"
                );
            }
        }
    }

    #[test]
    fn retryable_statuses_include_5xx_and_explicit_4xx() {
        assert!(is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(is_retryable_status(StatusCode::BAD_GATEWAY));
        assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(is_retryable_status(StatusCode::REQUEST_TIMEOUT));
        assert!(is_retryable_status(StatusCode::TOO_EARLY));
        assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
    }

    #[test]
    fn retryable_statuses_exclude_other_4xx_and_success() {
        assert!(!is_retryable_status(StatusCode::OK));
        assert!(!is_retryable_status(StatusCode::BAD_REQUEST));
        assert!(!is_retryable_status(StatusCode::UNAUTHORIZED));
        assert!(!is_retryable_status(StatusCode::NOT_FOUND));
        assert!(!is_retryable_status(StatusCode::CONFLICT));
    }

    #[test]
    fn budget_starts_full() {
        let budget = RetryBudget::new(10, 1);
        assert_eq!(budget.available(), 10);
    }

    #[test]
    fn budget_withdraw_exhaustion() {
        let budget = RetryBudget::new(3, 1);
        assert!(budget.try_withdraw());
        assert!(budget.try_withdraw());
        assert!(budget.try_withdraw());
        assert!(!budget.try_withdraw());
        assert_eq!(budget.available(), 0);
    }

    #[test]
    fn budget_deposit_adds_tokens() {
        let budget = RetryBudget::new(5, 2);
        budget.try_withdraw();
        budget.try_withdraw();
        assert_eq!(budget.available(), 3);
        budget.deposit();
        assert_eq!(budget.available(), 5);
    }

    #[test]
    fn budget_deposit_capped_at_max() {
        let budget = RetryBudget::new(3, 5);
        budget.deposit();
        assert_eq!(budget.available(), 3);
    }

    #[test]
    fn budget_clone_shares_state() {
        let a = RetryBudget::new(2, 1);
        let b = a.clone();
        assert!(a.try_withdraw());
        assert!(b.try_withdraw());
        assert!(!a.try_withdraw());
    }

    #[test]
    fn config_with_budget() {
        let budget = RetryBudget::new(10, 1);
        let cfg = RetryConfig::default().budget(budget);
        assert!(cfg.budget.is_some());
    }

    #[test]
    fn parse_retry_after_seconds() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "120".parse().unwrap());
        let delay = parse_retry_after(&headers).unwrap();
        assert_eq!(delay, Duration::from_secs(120));
    }

    #[test]
    fn parse_retry_after_zero() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "0".parse().unwrap());
        let delay = parse_retry_after(&headers).unwrap();
        assert_eq!(delay, Duration::from_secs(0));
    }

    #[test]
    fn parse_retry_after_missing() {
        let headers = HeaderMap::new();
        assert!(parse_retry_after(&headers).is_none());
    }

    #[test]
    fn parse_retry_after_invalid() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "not-a-number".parse().unwrap());
        assert!(parse_retry_after(&headers).is_none());
    }

    #[test]
    fn parse_http_date_valid() {
        let dt = parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT");
        assert!(dt.is_some());
        let secs = dt
            .unwrap()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(secs, 1445412480);
    }

    #[test]
    fn parse_http_date_too_few_parts() {
        assert!(parse_http_date("Wed, 21 Oct").is_none());
    }

    #[test]
    fn parse_http_date_bad_month() {
        assert!(parse_http_date("Wed, 21 Xyz 2015 07:28:00 GMT").is_none());
    }

    #[test]
    fn parse_http_date_bad_day() {
        assert!(parse_http_date("Wed, XX Oct 2015 07:28:00 GMT").is_none());
    }

    #[test]
    fn parse_http_date_bad_year() {
        assert!(parse_http_date("Wed, 21 Oct XXXX 07:28:00 GMT").is_none());
    }

    #[test]
    fn parse_http_date_bad_time_format() {
        assert!(parse_http_date("Wed, 21 Oct 2015 07:28 GMT").is_none());
    }

    #[test]
    fn parse_http_date_bad_time_values() {
        assert!(parse_http_date("Wed, 21 Oct 2015 AA:BB:CC GMT").is_none());
    }

    #[test]
    fn parse_http_date_all_months() {
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        for m in months {
            let date = format!("Wed, 15 {m} 2020 12:00:00 GMT");
            assert!(parse_http_date(&date).is_some(), "failed for month {m}");
        }
    }

    #[test]
    fn parse_http_date_leap_year() {
        let dt = parse_http_date("Sat, 29 Feb 2020 00:00:00 GMT");
        assert!(dt.is_some());
    }

    #[test]
    fn parse_retry_after_http_date_in_future() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::RETRY_AFTER,
            "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap(),
        );
        assert!(parse_retry_after(&headers).is_some_and(|delay| !delay.is_zero()));
    }

    #[test]
    fn parse_retry_after_kind_with_samples_wall_clock_only_for_non_digit_values() {
        let wall_anchor = UnixTime::from_secs(1_796_947_200); // 2026-12-11T00:00:00Z
        let calls = Cell::new(0_usize);
        let sample_wall = || {
            calls.set(calls.get() + 1);
            wall_anchor
        };

        // Absent header -> None, zero wall reads.
        let empty = HeaderMap::new();
        assert_eq!(parse_retry_after_kind_with(&empty, sample_wall), None);
        assert_eq!(calls.get(), 0);

        // Empty and OWS-only values -> None, zero wall reads.
        let mut blank = HeaderMap::new();
        blank.insert(http::header::RETRY_AFTER, "".parse().unwrap());
        assert_eq!(parse_retry_after_kind_with(&blank, sample_wall), None);
        blank.insert(http::header::RETRY_AFTER, " \t ".parse().unwrap());
        assert_eq!(parse_retry_after_kind_with(&blank, sample_wall), None);
        assert_eq!(calls.get(), 0);

        // Non-UTF-8 bytes -> None, zero wall reads.
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_bytes(b"\x80\xff").unwrap(),
        );
        assert_eq!(parse_retry_after_kind_with(&non_utf8, sample_wall), None);
        assert_eq!(calls.get(), 0);

        // Duplicate headers -> None, zero wall reads.
        let mut dup = HeaderMap::new();
        dup.append(http::header::RETRY_AFTER, "5".parse().unwrap());
        dup.append(http::header::RETRY_AFTER, "5".parse().unwrap());
        assert_eq!(parse_retry_after_kind_with(&dup, sample_wall), None);
        assert_eq!(calls.get(), 0);

        // delay-seconds -> DelaySeconds, zero wall reads (including saturation).
        let mut seconds = HeaderMap::new();
        seconds.insert(http::header::RETRY_AFTER, " \t42\t ".parse().unwrap());
        assert_eq!(
            parse_retry_after_kind_with(&seconds, sample_wall),
            Some(ParsedRetryAfter::DelaySeconds(Duration::from_secs(42)))
        );
        assert_eq!(calls.get(), 0);

        let mut overflow = HeaderMap::new();
        overflow.insert(
            http::header::RETRY_AFTER,
            "99999999999999999999999999".parse().unwrap(),
        );
        assert_eq!(
            parse_retry_after_kind_with(&overflow, sample_wall),
            Some(ParsedRetryAfter::DelaySeconds(Duration::from_secs(
                u64::MAX
            )))
        );
        assert_eq!(calls.get(), 0);

        // Future HTTP-date -> HttpDateDelay, samples wall clock exactly once.
        let mut date = HeaderMap::new();
        date.insert(
            http::header::RETRY_AFTER,
            "Fri, 11 Dec 2026 00:00:15 GMT".parse().unwrap(),
        );
        assert_eq!(
            parse_retry_after_kind_with(&date, sample_wall),
            Some(ParsedRetryAfter::HttpDateDelay(Duration::from_secs(15)))
        );
        assert_eq!(calls.get(), 1);

        // Past HTTP-date -> HttpDateDelay(Duration::ZERO), samples wall clock once.
        let mut past_date = HeaderMap::new();
        past_date.insert(
            http::header::RETRY_AFTER,
            "Thu, 10 Dec 2026 23:59:59 GMT".parse().unwrap(),
        );
        assert_eq!(
            parse_retry_after_kind_with(&past_date, sample_wall),
            Some(ParsedRetryAfter::HttpDateDelay(Duration::ZERO))
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn idempotent_methods() {
        for method in [
            http::Method::GET,
            http::Method::HEAD,
            http::Method::PUT,
            http::Method::DELETE,
            http::Method::OPTIONS,
            http::Method::TRACE,
        ] {
            assert!(is_idempotent(&method), "{method} should be idempotent");
        }
    }

    #[test]
    fn non_idempotent_methods() {
        for method in [http::Method::POST, http::Method::PATCH] {
            assert!(!is_idempotent(&method), "{method} should not be idempotent");
        }
    }

    #[test]
    #[should_panic(expected = "backoff_multiplier must be finite and non-negative")]
    fn backoff_multiplier_rejects_nan() {
        RetryConfig::default().backoff_multiplier(f64::NAN);
    }

    #[test]
    #[should_panic(expected = "backoff_multiplier must be finite and non-negative")]
    fn backoff_multiplier_rejects_infinity() {
        RetryConfig::default().backoff_multiplier(f64::INFINITY);
    }

    #[test]
    #[should_panic(expected = "backoff_multiplier must be finite and non-negative")]
    fn backoff_multiplier_rejects_negative() {
        RetryConfig::default().backoff_multiplier(-1.0);
    }

    #[test]
    fn backoff_multiplier_accepts_zero() {
        let cfg = RetryConfig::default().backoff_multiplier(0.0);
        assert_eq!(cfg.delay_for_attempt(1), Duration::ZERO);
    }

    // ────────────────────────────────────────────────────────
    // is_retryable_status full coverage
    // ────────────────────────────────────────────────────────

    #[test]
    fn is_retryable_status_too_early_is_retryable() {
        assert!(is_retryable_status(StatusCode::TOO_EARLY));
    }

    #[test]
    fn is_retryable_status_too_many_requests_is_retryable() {
        assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
    }

    #[test]
    fn is_retryable_status_service_unavailable_is_retryable() {
        assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
    }

    #[test]
    fn is_retryable_status_internal_server_error_is_retryable() {
        assert!(is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR));
    }

    #[test]
    fn is_retryable_status_ok_not_retryable() {
        assert!(!is_retryable_status(StatusCode::OK));
    }

    #[test]
    fn is_retryable_status_bad_request_not_retryable() {
        assert!(!is_retryable_status(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn is_retryable_status_unauthorized_not_retryable() {
        assert!(!is_retryable_status(StatusCode::UNAUTHORIZED));
    }

    #[test]
    fn is_retryable_status_not_found_not_retryable() {
        assert!(!is_retryable_status(StatusCode::NOT_FOUND));
    }

    #[test]
    fn is_retryable_status_moved_permanently_not_retryable() {
        assert!(!is_retryable_status(StatusCode::MOVED_PERMANENTLY));
    }

    #[test]
    fn is_retryable_status_misdirected_request_not_retryable() {
        assert!(!is_retryable_status(StatusCode::MISDIRECTED_REQUEST));
    }

    #[test]
    fn is_retryable_status_matches_exact_default_set_across_all_codes() {
        for code in 100..=999u16 {
            let status = StatusCode::from_u16(code).unwrap();
            let expected = matches!(code, 408 | 425 | 429 | 500..=599);
            assert_eq!(
                is_retryable_status(status),
                expected,
                "unexpected retryable classification for HTTP {code}"
            );
        }
    }

    // ────────────────────────────────────────────────────────
    // parse_retry_after edge cases
    // ────────────────────────────────────────────────────────

    #[test]
    fn parse_retry_after_whitespace_around_value() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, " 120 ".parse().unwrap());
        let delay = parse_retry_after(&headers).unwrap();
        assert_eq!(delay, Duration::from_secs(120));
    }

    #[test]
    fn parse_retry_after_very_large_value_no_panic() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "999999999".parse().unwrap());
        let delay = parse_retry_after(&headers).unwrap();
        assert_eq!(delay, Duration::from_secs(999999999));
    }

    #[test]
    fn parse_retry_after_empty_string_returns_none() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "".parse().unwrap());
        assert!(parse_retry_after(&headers).is_none());
    }

    #[test]
    fn parse_retry_after_whitespace_only_returns_none() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "   ".parse().unwrap());
        assert!(parse_retry_after(&headers).is_none());
    }

    // ────────────────────────────────────────────────────────
    // RetryBudget edge cases
    // ────────────────────────────────────────────────────────

    #[test]
    fn budget_max_tokens_zero() {
        let budget = RetryBudget::new(0, 1);
        assert_eq!(budget.available(), 0);
        assert!(!budget.try_withdraw());
    }

    #[test]
    fn budget_deposit_restores_exhausted_tokens() {
        let budget = RetryBudget::new(2, 1);
        assert!(budget.try_withdraw());
        assert!(budget.try_withdraw());
        assert_eq!(budget.available(), 0);
        assert!(!budget.try_withdraw());
        budget.deposit();
        assert_eq!(budget.available(), 1);
        assert!(budget.try_withdraw());
    }

    #[test]
    fn budget_multiple_withdraws_until_exhaustion_consistent() {
        let budget = RetryBudget::new(5, 1);
        let mut count = 0;
        while budget.try_withdraw() {
            count += 1;
        }
        assert_eq!(count, 5);
        for _ in 0..10 {
            assert!(!budget.try_withdraw());
        }
    }

    // ────────────────────────────────────────────────────────
    // delay_for_attempt boundary
    // ────────────────────────────────────────────────────────

    #[test]
    fn delay_for_attempt_first_is_initial_backoff() {
        let cfg = RetryConfig::default();
        assert_eq!(cfg.delay_for_attempt(0), cfg.initial_backoff);
    }

    #[test]
    fn delay_for_attempt_at_max_backoff_boundary() {
        let cfg = RetryConfig::default().max_backoff(Duration::from_millis(500));
        // 100 * 2^3 = 800, capped at max_backoff 500
        assert_eq!(cfg.delay_for_attempt(3), Duration::from_millis(500));
    }

    #[test]
    fn delay_for_attempt_zero_multiplier_zero_delay() {
        let cfg = RetryConfig::default().backoff_multiplier(0.0);
        assert_eq!(cfg.delay_for_attempt(1), Duration::ZERO);
        assert_eq!(cfg.delay_for_attempt(10), Duration::ZERO);
    }

    // ────────────────────────────────────────────────────────
    // Idempotency
    // ────────────────────────────────────────────────────────

    #[test]
    fn post_not_idempotent() {
        assert!(!is_idempotent(&http::Method::POST));
    }

    #[test]
    fn patch_not_idempotent() {
        assert!(!is_idempotent(&http::Method::PATCH));
    }

    // ────────────────────────────────────────────────────────
    // RequestBody::Streaming try_clone
    // ────────────────────────────────────────────────────────

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn request_body_streaming_try_clone_returns_none() {
        use crate::body::{RequestBody, StreamingBody};
        let streaming_body = StreamingBody::empty();
        let body = RequestBody::Streaming(streaming_body);
        assert!(body.try_clone().is_none());
    }

    #[test]
    fn retry_after_rejects_overflow_and_invalid_calendar_values() {
        for invalid in [
            "Wed, 21 Oct 18446744073709551615 07:28:00 GMT",
            "Wed, 31 Feb 2099 07:28:00 GMT",
            "+10",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, invalid.parse().unwrap());
            assert_eq!(parse_retry_after(&headers), None);
        }
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT")
        );
    }

    //= references/rfc/rfc9110.txt#section-10.2.3
    //= type=test
    //# A delay-seconds value is a non-negative decimal integer, representing
    //# time in seconds.
    //#
    //#   delay-seconds  = 1*DIGIT
    #[test]
    fn parse_retry_after_delay_seconds_strict_and_saturating() {
        // Valid 1*DIGIT forms including leading zeros, OWS, u64::MAX, and overflow saturation.
        for (raw, expected) in [
            ("0", Duration::ZERO),
            ("000", Duration::ZERO),
            ("00120", Duration::from_secs(120)),
            (" \t 42 \t ", Duration::from_secs(42)),
            ("18446744073709551615", Duration::from_secs(u64::MAX)),
            // Valid 1*DIGIT exceeding u64::MAX saturates safely.
            ("18446744073709551616", Duration::from_secs(u64::MAX)),
            (
                "999999999999999999999999999999999999",
                Duration::from_secs(u64::MAX),
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, raw.parse().unwrap());
            assert_eq!(
                parse_retry_after(&headers),
                Some(expected),
                "Retry-After: {raw:?}"
            );
        }

        // Invalid delay-seconds forms must return None.
        for bad in [
            "",
            " \t ",
            "+0",
            "+120",
            "-1",
            "-0",
            "1 0",
            "1\t0",
            "120s",
            "12.5",
            "0x10",
            "10, 20",
            "10;foo=bar",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, bad.parse().unwrap());
            assert_eq!(
                parse_retry_after(&headers),
                None,
                "invalid Retry-After {bad:?} must return None"
            );
        }

        // Non-ASCII bytes in HeaderValue must return None.
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_bytes(b"\xff120").unwrap(),
        );
        assert_eq!(parse_retry_after(&non_utf8), None);
    }

    //= references/rfc/rfc9110.txt#section-10.2.3
    //= type=test
    //# The Retry-After field value can be either an HTTP-date or a number of
    //# seconds to delay after receiving the response.
    //#
    //#   Retry-After = HTTP-date / delay-seconds
    #[test]
    fn parse_retry_after_http_date_future_exact_past_and_all_formats() {
        // Fixed reference time: 2026-12-11T00:00:00.000Z
        let now_secs = crate::http_date::assemble_http_date(2026, 12, 11, 0, 0, 0)
            .unwrap()
            .unix_secs;
        let now = UnixTime::from_secs(now_secs);

        // Future IMF-fixdate (with OWS) -> exact delta
        let mut h = HeaderMap::new();
        h.insert(
            http::header::RETRY_AFTER,
            " \t Fri, 11 Dec 2026 00:02:00 GMT \t ".parse().unwrap(),
        );
        assert_eq!(
            parse_retry_after_at(&h, now),
            Some(Duration::from_secs(120))
        );

        // Subsecond `now` produces exact subsecond remaining delay.
        let now_half = now.checked_add(Duration::from_millis(250)).unwrap();
        assert_eq!(
            parse_retry_after_at(&h, now_half),
            Some(Duration::new(119, 750_000_000))
        );

        // Future RFC 850 and asctime formats
        for future in ["Friday, 11-Dec-26 00:01:30 GMT", "Fri Dec 11 00:01:30 2026"] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, future.parse().unwrap());
            assert_eq!(
                parse_retry_after_at(&headers, now),
                Some(Duration::from_secs(90)),
                "format {future:?}"
            );
        }

        // Exact `now` and past dates yield Duration::ZERO (matching Retry-After: 0).
        for past_or_now in [
            "Fri, 11 Dec 2026 00:00:00 GMT",
            "Fri, 11 Dec 2026 00:00:00 GMT",
            "Thu, 10 Dec 2026 23:59:59 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sat, 01 Jan 0000 00:00:00 GMT",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, past_or_now.parse().unwrap());
            assert_eq!(
                parse_retry_after_at(&headers, now),
                Some(Duration::ZERO),
                "past/now date {past_or_now:?} must yield Duration::ZERO"
            );
        }

        // Invalid calendar/syntax dates still return None.
        for invalid in [
            "fri, 11 Dec 2026 00:02:00 GMT",
            "Fri, 11 Dec 2026 00:02:00 UTC",
            "Fri, 29 Feb 2026 00:02:00 GMT",
            "Fri, 31 Apr 2026 00:02:00 GMT",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, invalid.parse().unwrap());
            assert_eq!(parse_retry_after_at(&headers, now), None);
        }
    }

    #[test]
    fn parse_retry_after_rejects_multiple_headers() {
        let mut headers = HeaderMap::new();
        headers.append(http::header::RETRY_AFTER, "10".parse().unwrap());
        headers.append(http::header::RETRY_AFTER, "20".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), None);

        let mut dup_same = HeaderMap::new();
        dup_same.append(http::header::RETRY_AFTER, "5".parse().unwrap());
        dup_same.append(http::header::RETRY_AFTER, "5".parse().unwrap());
        assert_eq!(parse_retry_after(&dup_same), None);
    }

    #[test]
    fn delay_for_attempt_handles_overflow_huge_attempts_duration_max_and_subms() {
        // Huge attempt counts (> i32::MAX) must saturate at max_backoff, never wrap negative.
        let cfg = RetryConfig::default();
        assert_eq!(cfg.delay_for_attempt(1000), cfg.max_backoff);
        assert_eq!(cfg.delay_for_attempt(i32::MAX as u32), cfg.max_backoff);
        assert_eq!(
            cfg.delay_for_attempt((i32::MAX as u32) + 1),
            cfg.max_backoff
        );
        assert_eq!(cfg.delay_for_attempt(u32::MAX), cfg.max_backoff);

        // Zero initial_backoff must stay ZERO even when multiplier^attempt overflows to +inf
        // (regression for 0.0 * inf = NaN clamping to max_backoff).
        let zero_init = RetryConfig::default().initial_backoff(Duration::ZERO);
        assert_eq!(zero_init.delay_for_attempt(0), Duration::ZERO);
        assert_eq!(zero_init.delay_for_attempt(2000), Duration::ZERO);
        assert_eq!(zero_init.delay_for_attempt(u32::MAX), Duration::ZERO);

        // Zero max_backoff always yields ZERO.
        let zero_max = RetryConfig::default().max_backoff(Duration::ZERO);
        assert_eq!(zero_max.delay_for_attempt(0), Duration::ZERO);
        assert_eq!(zero_max.delay_for_attempt(u32::MAX), Duration::ZERO);

        // initial_backoff > max_backoff clamps even on attempt 0.
        let clamped_init = RetryConfig::default()
            .initial_backoff(Duration::from_secs(60))
            .max_backoff(Duration::from_secs(5));
        assert_eq!(clamped_init.delay_for_attempt(0), Duration::from_secs(5));

        // Duration::MAX does not panic or underflow.
        let max_cfg = RetryConfig::default()
            .initial_backoff(Duration::MAX)
            .max_backoff(Duration::MAX);
        assert_eq!(max_cfg.delay_for_attempt(0), Duration::MAX);
        assert_eq!(max_cfg.delay_for_attempt(1), Duration::MAX);
        assert_eq!(max_cfg.delay_for_attempt(u32::MAX), Duration::MAX);

        let grow_to_max = RetryConfig::default()
            .initial_backoff(Duration::from_secs(1))
            .max_backoff(Duration::MAX);
        assert_eq!(grow_to_max.delay_for_attempt(1000), Duration::MAX);
        assert_eq!(grow_to_max.delay_for_attempt(u32::MAX), Duration::MAX);

        // Sub-millisecond initial_backoff is preserved instead of truncating to zero.
        let sub_ms = RetryConfig::default()
            .initial_backoff(Duration::from_micros(500))
            .max_backoff(Duration::from_secs(1));
        assert_eq!(sub_ms.delay_for_attempt(0), Duration::from_micros(500));
        assert_eq!(sub_ms.delay_for_attempt(1), Duration::from_millis(1));
        assert_eq!(sub_ms.delay_for_attempt(2), Duration::from_millis(2));

        // Fractional multiplier (decaying backoff) handles huge attempt without wrapping.
        let decay = RetryConfig::default()
            .initial_backoff(Duration::from_secs(1))
            .backoff_multiplier(0.5);
        assert_eq!(decay.delay_for_attempt(1), Duration::from_millis(500));
        assert_eq!(decay.delay_for_attempt(u32::MAX), Duration::ZERO);

        // Multiplier 0.0 with huge attempt must stay ZERO (not 0^-1 = +inf).
        let zero_mult = RetryConfig::default().backoff_multiplier(0.0);
        assert_eq!(zero_mult.delay_for_attempt(0), Duration::from_millis(100));
        assert_eq!(zero_mult.delay_for_attempt(u32::MAX), Duration::ZERO);

        // Direct field mutation to NaN/negative/infinity must never panic.
        let mut mutated = RetryConfig {
            backoff_multiplier: f64::NAN,
            ..RetryConfig::default()
        };
        assert_eq!(mutated.delay_for_attempt(1), Duration::from_millis(100));
        mutated.backoff_multiplier = -2.0;
        assert_eq!(mutated.delay_for_attempt(1), Duration::ZERO);
        mutated.backoff_multiplier = f64::INFINITY;
        assert_eq!(mutated.delay_for_attempt(1), mutated.max_backoff);
    }

    #[test]
    fn is_retryable_error_classifies_tls_variants() {
        use std::io::ErrorKind;

        use crate::tls::TlsError;

        // Transient handshake transport drops are retryable (bare and Context-wrapped).
        for retryable in [
            TlsError::UnexpectedEof,
            TlsError::Io {
                kind: ErrorKind::ConnectionReset,
                os_code: None,
                message: "reset".to_owned(),
            },
            TlsError::Io {
                kind: ErrorKind::TimedOut,
                os_code: None,
                message: "timed out".to_owned(),
            },
        ] {
            let err = AioductError::Tls(retryable);
            assert!(is_retryable_error(&err), "expected retryable: {err:?}");
            let wrapped = err.with_url("https://example.com/".parse().unwrap());
            assert!(is_retryable_error(&wrapped));
        }

        // Verification, alert, ALPN, protocol, config, PEM, and terminal I/O are not retryable.
        for non_retryable in [
            TlsError::Certificate {
                message: "unknown ca".to_owned(),
            },
            TlsError::PeerAlert {
                alert_id: Some(42),
                message: "bad cert".to_owned(),
            },
            TlsError::AlpnMismatch {
                message: "no alpn".to_owned(),
            },
            TlsError::Handshake {
                message: "corrupt".to_owned(),
            },
            TlsError::Io {
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            },
            TlsError::InvalidConfig {
                message: "bad config".to_owned(),
            },
            TlsError::ConnectorNotConfigured,
            TlsError::BackendUnavailable,
            TlsError::PemEmpty,
        ] {
            let err = AioductError::Tls(non_retryable);
            assert!(!is_retryable_error(&err), "expected non-retryable: {err:?}");
        }
    }

    #[test]
    fn is_retryable_error_classifies_proxy_and_http_protocol_variants() {
        use std::io::ErrorKind;

        use crate::proxy::{
            ProxyConnectResponseKind, ProxyError, ProxyProtocol, Socks4ReplyCode,
            Socks5AuthFailure, Socks5ReplyCode,
        };
        use crate::{
            Http2ErrorScope, HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind,
            QuicConnectErrorKind, QuicDriverErrorKind,
        };

        for retryable in [
            AioductError::Proxy(ProxyError::Io {
                protocol: ProxyProtocol::Http,
                kind: ErrorKind::ConnectionReset,
                os_code: None,
                message: "reset".to_owned(),
            }),
            AioductError::Proxy(ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::RequestRejectedOrFailed,
            }),
            AioductError::Proxy(ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionRefused,
            }),
            AioductError::HttpProtocol(HttpProtocolError::Io {
                kind: ErrorKind::BrokenPipe,
                os_code: None,
                message: "pipe".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
                message: "closed".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                message: "idle".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_REFUSED_STREAM,
                message: "refused".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 1,
                message: "goaway".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3GoAway {
                last_stream_id: 0,
                message: "goaway".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "rejected".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message: "retired".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::Reset,
                message: "reset".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::LocallyClosed,
                message: "closed".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Remote,
                error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
                frame_type: None,
                reason: "refused".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Stopped,
                endpoint_lost: false,
                message: "stopped".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Io {
                    kind: ErrorKind::HostUnreachable,
                    os_code: None,
                },
                endpoint_lost: true,
                message: "unreachable".to_owned(),
            }),
        ] {
            assert!(
                is_retryable_error(&retryable),
                "expected retryable: {retryable:?}"
            );
            let wrapped = retryable.with_url("https://example.com/".parse().unwrap());
            assert!(is_retryable_error(&wrapped));
        }

        for non_retryable in [
            AioductError::Proxy(ProxyError::EmptyChain),
            AioductError::Proxy(ProxyError::ConnectRejected {
                status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: vec!["Basic realm=\"corp\"".to_owned()],
            }),
            AioductError::Proxy(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::InvalidStatusLine,
            )),
            AioductError::Proxy(ProxyError::Socks5Auth(
                Socks5AuthFailure::CredentialsRejected { status: 1 },
            )),
            AioductError::Proxy(ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::GeneralFailure,
            }),
            AioductError::Proxy(ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::AddressTypeNotSupported,
            }),
            AioductError::Proxy(ProxyError::Io {
                protocol: ProxyProtocol::Socks5,
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Parse {
                message: "bad status".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                message: "too large".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::RequestBody {
                message: "upload failed".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::BodyWriteAborted {
                message: "aborted".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::UpgradeUnavailable {
                message: "no upgrade".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Local,
                reason_code: HttpProtocolError::H2_CANCEL,
                message: "local cancel".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Local,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 0,
                message: "local goaway".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
                message: "protocol error".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_VERSION_FALLBACK,
                message: "fallback".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
                message: "fallback".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(0x105), // H3_FRAME_UNEXPECTED
                message: "unexpected frame".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                message: "closing locally".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                code: Some(HttpProtocolError::H3_MESSAGE_ERROR),
                message: "malformed".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3AmbiguousRejection {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "rejected after 100 Continue".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicConnect {
                kind: QuicConnectErrorKind::InvalidRemoteAddress,
                message: "port 0".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Local,
                error_code: 0x100 + 42,
                frame_type: None,
                reason: "bad cert".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::VersionMismatch,
                message: "version".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Io {
                    kind: ErrorKind::PermissionDenied,
                    os_code: None,
                },
                endpoint_lost: true,
                message: "permission denied".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Protocol,
                endpoint_lost: true,
                message: "wrapped rustls".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Protocol {
                version: None,
                message: "unexpected".to_owned(),
            }),
            AioductError::InvalidMethod("BAD".to_owned()),
            AioductError::BodyEncode {
                kind: crate::BodyEncodeKind::Json,
                message: "encode failed".to_owned(),
            },
            AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Utf8 {
                    valid_up_to: 0,
                    error_len: Some(1),
                },
                message: "bad utf-8".to_owned(),
            },
            AioductError::ChunkDownload(crate::ChunkDownloadError::UnexpectedMultipartByteRanges),
            AioductError::Entropy {
                os_code: Some(38),
                message: "entropy failed".to_owned(),
            },
            AioductError::Internal {
                message: "invariant",
            },
        ] {
            assert!(
                !is_retryable_error(&non_retryable),
                "expected non-retryable: {non_retryable:?}"
            );
        }

        #[cfg(feature = "wasi-p2")]
        {
            assert!(is_retryable_error(&AioductError::Wasi(
                crate::WasiError::DestinationUnavailable
            )));
            assert!(!is_retryable_error(&AioductError::Wasi(
                crate::WasiError::ConfigurationError
            )));
        }
    }
}
