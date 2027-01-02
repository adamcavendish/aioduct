use http::Uri;

use crate::error::{AioductError, HttpProtocolError};
use crate::h2_transport::H2SendOutcome;
use crate::mode::{ExecutionMode, SendMode};
use crate::observer::{
    AttemptObserver, ConnectionAcquisitionPhase, ConnectionAcquisitionResource, PhaseSkipReason,
    PoolLookupResult, RetryReason,
};
use crate::pool::{H2Body, HttpConnection, PoolKey, PooledConnection};
use crate::response::{Response, ResponseBody};

use super::replay::ReplayReason;
use super::request_replay::ReplayableRequestHead;

/// Emit `PoolLookup` skip/start observation events before checking the connection pool.
#[inline]
pub(super) fn observe_pool_lookup_start(
    can_use_pooled_connection: bool,
    observer: Option<&AttemptObserver>,
) {
    let Some(observer) = observer.filter(|observer| observer.acquisition_enabled()) else {
        return;
    };
    if !can_use_pooled_connection {
        observer.acquisition_skipped(
            ConnectionAcquisitionPhase::PoolLookup,
            PhaseSkipReason::BypassedByConfiguration,
        );
    } else {
        observer.acquisition_started(ConnectionAcquisitionPhase::PoolLookup);
    }
}

/// Emit `PoolLookup` completion and hit/miss result after checking the connection pool.
#[inline]
pub(super) fn observe_pool_lookup_result(
    can_use_pooled_connection: bool,
    hit: bool,
    observer: Option<&AttemptObserver>,
) {
    if can_use_pooled_connection
        && let Some(observer) = observer.filter(|observer| observer.acquisition_enabled())
    {
        observer.acquisition_completed(ConnectionAcquisitionPhase::PoolLookup);
        observer.pool_lookup(if hit {
            PoolLookupResult::Hit
        } else {
            PoolLookupResult::Miss
        });
    }
}

pub(super) enum ConnectionSource {
    Fresh,
    Reused,
}

/// Emit `ConnectionAcquired` before sending a request on a checked-out or fresh connection.
#[inline]
pub(super) fn observe_connection_acquired<B>(
    conn: &PooledConnection<B>,
    source: ConnectionSource,
    observer: Option<&AttemptObserver>,
) {
    if let Some(observer) = observer.filter(|observer| observer.acquisition_enabled()) {
        observer.acquisition_acquired(
            if conn.is_h2_or_h3() {
                ConnectionAcquisitionResource::Stream
            } else {
                ConnectionAcquisitionResource::Connection
            },
            conn.metrics.association(),
            conn.version(),
            conn.endpoint(),
            matches!(source, ConnectionSource::Reused),
        );
    }
}

/// Report the accepted replay before rebuilding the request. A peer rejection
/// or version fallback can leave the underlying connection healthy.
#[inline]
pub(super) fn observe_transport_retry(
    error: &AioductError,
    replay: Option<ReplayReason>,
    observer: Option<&AttemptObserver>,
) {
    if let (Some(observer), Some(replay)) = (observer, replay) {
        let reason = if replay == ReplayReason::AmbiguousTransportFailure {
            RetryReason::StaleConnection
        } else {
            RetryReason::Error { error }
        };
        observer.transport_retry(error, reason);
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "Return successful responses without a heap allocation"
)]
pub(crate) enum DispatchOutcome<B, M: ExecutionMode = SendMode> {
    Response(Response<ResponseBody<M>>),
    Retry(http::Request<B>),
    RecoverH2(H2Recovery),
}

/// Re-enter admission after releasing the original H2 connection and exchange handles.
pub(crate) struct H2Recovery {
    reason: ReplayReason,
    error: AioductError,
    head: Box<ReplayableRequestHead>,
}

impl H2Recovery {
    pub(super) fn new(
        error: AioductError,
        head: Option<ReplayableRequestHead>,
        reason: ReplayReason,
    ) -> Result<Self, AioductError> {
        let Some(head) = head else { return Err(error) };
        Ok(Self {
            reason,
            error,
            head: Box::new(head),
        })
    }

    pub(super) fn claim<B: 'static>(
        self,
        budget: &mut super::replay::StaleReplayBudget,
        pool: &crate::pool::ConnectionPool<B>,
        body: super::BodyReplayability,
        timeouts: super::AttemptTimeouts,
        first_byte: Option<&crate::timeout::FirstByte>,
        on_retry: impl FnOnce(&AioductError, crate::observer::RetryReason<'_>),
    ) -> Result<(ReplayableRequestHead, super::DispatchDeadline), AioductError> {
        let policy = super::replay::RequestReplayPolicy::new(self.head.method(), body);
        if !budget.claim(policy, self.reason) {
            return Err(self.error);
        }
        let deadline = if self.reason == ReplayReason::ProvenUnprocessed {
            if let Some(clock) = first_byte {
                clock.clear();
            }
            timeouts.request_deadline()
        } else {
            timeouts.recovery_deadline(first_byte)
        };
        deadline.check()?;
        let reason = if self.reason == ReplayReason::AmbiguousTransportFailure {
            pool.record_stale_reuse_retry();
            crate::observer::RetryReason::StaleConnection
        } else {
            crate::observer::RetryReason::Error { error: &self.error }
        };
        on_retry(&self.error, reason);
        Ok((*self.head, deadline))
    }
}

mod h1;
pub(super) use h1::FinishResponseMode;
pub(crate) use h1::{H1Body, LocalH1Returns, SendH1Returns};

// A request recovered before serialization can be retried on another protocol.
// Track only whether this attempt synthesized an HTTP/1 Host header so
// explicit and signed fields stay intact without allocating Extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AutomaticHost {
    None,
    Synthesized,
}

// Track whether HTTP/1 deferred-TE finalization synthesized `Connection: TE`
// so a request recovered before serialization does not carry a forbidden
// connection-specific header onto a subsequent HTTP/2 or HTTP/3 attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SynthesizedTeConnection {
    None,
    StripConnection,
}

pub(super) enum PooledSendOutcome<B> {
    /// Connection was already known closed/broken synchronously before
    /// enqueueing the request onto the transport; original request is intact.
    PreSubmitRejected {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    /// QUIC rejected 0-RTT early data and discarded all 0-RTT streams on this
    /// connection; the underlying 1-RTT connection can still serve a retry.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    ZeroRttRejected,
    Failed(AioductError),
}

impl<B> PooledSendOutcome<B> {
    pub(super) fn into_error(self) -> AioductError {
        match self {
            Self::PreSubmitRejected { error, .. }
            | Self::Recovered { error, .. }
            | Self::Failed(error) => error,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Self::ZeroRttRejected => AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                code: None,
                message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
            }),
        }
    }
}

impl<B> From<AioductError> for PooledSendOutcome<B> {
    fn from(error: AioductError) -> Self {
        Self::Failed(error)
    }
}

/// Hyper enqueues synchronously, then returns a future for the dispatch result.
/// On cancellation, consult an already delivered intact request before the
/// enclosing logical retry decides whether to refund its token.
#[allow(
    clippy::result_large_err,
    reason = "Hyper returns the original request inline for replay"
)]
async fn hyper_handoff<B, T>(
    sent: impl Future<Output = Result<T, hyper::client::conn::TrySendError<http::Request<B>>>>,
    first_handoff: bool,
) -> Result<T, hyper::client::conn::TrySendError<http::Request<B>>> {
    if !first_handoff {
        return sent.await;
    }
    struct PendingReturn<'a, F: Future> {
        result: std::pin::Pin<&'a mut F>,
        pending: bool,
    }
    impl<F: Future> Drop for PendingReturn<'_, F> {
        fn drop(&mut self) {
            if self.pending {
                let _ = self
                    .result
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            }
        }
    }
    let result = std::pin::pin!(async {
        let result = sent.await;
        if let Err(error) = &result
            && let Some(retry) = error
                .message()
                .and_then(|req| req.extensions().get::<super::RetryDispatch>())
        {
            retry.returned_intact();
        }
        result
    });
    let mut guard = PendingReturn {
        result,
        pending: true,
    };
    let result = guard.result.as_mut().await;
    guard.pending = false;
    result
}

/// H2 enqueues synchronously, then returns a future for the dispatch result.
/// On cancellation, consult an already delivered intact request before the
/// enclosing logical retry decides whether to refund its token.
async fn h2_handoff<B>(
    sent: impl Future<
        Output = Result<
            crate::h2_transport::H2OpenedResponse,
            crate::h2_transport::H2SendOutcome<crate::pool::H2Body<B>>,
        >,
    >,
    first_handoff: bool,
) -> Result<
    crate::h2_transport::H2OpenedResponse,
    crate::h2_transport::H2SendOutcome<crate::pool::H2Body<B>>,
> {
    if !first_handoff {
        return sent.await;
    }
    struct PendingReturn<'a, F: Future> {
        result: std::pin::Pin<&'a mut F>,
        pending: bool,
    }
    impl<F: Future> Drop for PendingReturn<'_, F> {
        fn drop(&mut self) {
            if self.pending {
                let _ = self
                    .result
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            }
        }
    }
    let result = std::pin::pin!(async {
        let result = sent.await;
        if let Err(
            crate::h2_transport::H2SendOutcome::PreSubmitRejected { request, .. }
            | crate::h2_transport::H2SendOutcome::Recovered { request, .. },
        ) = &result
            && let Some(retry) = request.extensions().get::<super::RetryDispatch>()
        {
            retry.returned_intact();
        }
        result
    });
    let mut guard = PendingReturn {
        result,
        pending: true,
    };
    let result = guard.result.as_mut().await;
    guard.pending = false;
    result
}

use super::HttpEngineCore;

// ── Shared helpers (no runtime/connector bounds) ─────────────────────────────

#[derive(Clone, Copy)]
struct ObservationAttemptStarted;

impl<B: 'static> HttpEngineCore<B> {
    pub(crate) fn start_observed_attempt(request: &mut http::Request<B>, uri: &http::Uri) {
        if request.extensions().is_empty()
            || request
                .extensions()
                .get::<ObservationAttemptStarted>()
                .is_some()
        {
            return;
        }
        let Some(attempt) = request
            .extensions()
            .get::<crate::observer::RequestAttemptCounter>()
            .map(crate::observer::RequestAttemptCounter::started)
        else {
            return;
        };
        request.extensions_mut().insert(ObservationAttemptStarted);
        if let Some(observer) = request
            .extensions()
            .get::<crate::observer::AttemptObserver>()
        {
            observer.started(attempt, request.method(), uri);
        }
    }

    pub(super) fn finalize_deferred_request_headers<ReqBody>(
        request: &mut http::Request<ReqBody>,
        connection: &PooledConnection<B>,
    ) -> Result<SynthesizedTeConnection, AioductError> {
        let mut synthesized_te_connection = SynthesizedTeConnection::None;
        if !request.extensions().is_empty() {
            if let Some(target) = request
                .extensions()
                .get::<crate::forward::dispatch_plan::DeferredForwardTarget>()
                .cloned()
            {
                target.apply(request, connection.version());
            }

            if let Some(deferred_te) = request
                .extensions()
                .get::<crate::forward::dispatch_plan::DeferredTe>()
                .copied()
            {
                request.headers_mut().remove(http::header::TE);
                if connection.is_h2_or_h3() {
                    match deferred_te {
                        crate::forward::dispatch_plan::DeferredTe::Trailers
                        | crate::forward::dispatch_plan::DeferredTe::TrailersForH2OrH3 => {
                            request.headers_mut().insert(
                                http::header::TE,
                                http::HeaderValue::from_static("trailers"),
                            );
                        }
                        crate::forward::dispatch_plan::DeferredTe::InvalidForH2OrH3 => {
                            return Err(AioductError::InvalidHeader(
                                "HTTP/2 and HTTP/3 TE fields may contain only `trailers`"
                                    .to_owned(),
                            ));
                        }
                    }
                } else {
                    if deferred_te == crate::forward::dispatch_plan::DeferredTe::TrailersForH2OrH3
                        && request.headers().contains_key("signature-input")
                    {
                        return Err(AioductError::Unsupported(
                            "a negotiated HTTP/1.1 forward cannot retain a signature generated over an HTTP/2-only TE field"
                                .to_owned(),
                        ));
                    }
                    if deferred_te == crate::forward::dispatch_plan::DeferredTe::Trailers {
                        let had_connection =
                            request.headers().contains_key(http::header::CONNECTION);
                        crate::forward::restore_h1_te_trailers(request.headers_mut());
                        if !had_connection {
                            synthesized_te_connection = SynthesizedTeConnection::StripConnection;
                        }
                    }
                }
            }
            if let Some(framing) = request
                .extensions()
                .get::<crate::forward::dispatch_plan::DeferredForwardFraming>()
                .copied()
            {
                framing.apply(request.headers_mut(), connection.version())?;
            }
            if let Some(trailers) = request
                .extensions()
                .get::<crate::forward::dispatch_plan::DeferredForwardTrailers>()
            {
                trailers.apply(connection.version());
            }
        }
        crate::forward::validate_final_forward_request_headers(
            connection.version(),
            request.headers_mut(),
        )?;
        Ok(synthesized_te_connection)
    }

    pub(super) fn prepare_request_target_for_connection<ReqBody>(
        request: &mut http::Request<ReqBody>,
        connection: &PooledConnection<B>,
        full_uri: &Uri,
    ) -> Result<AutomaticHost, AioductError> {
        let automatic_host = prepare_automatic_host(request, full_uri, connection.is_h1())?;
        match &connection.conn {
            HttpConnection::H1(_) => prepare_h1_request_target(request, full_uri)?,
            HttpConnection::H2(_) => {
                prepare_h2_or_h3_request_target(request, full_uri, http::Version::HTTP_2)?
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => {
                prepare_h2_or_h3_request_target(request, full_uri, http::Version::HTTP_3)?
            }
        }
        Ok(automatic_host)
    }

    #[cfg(feature = "rustls")]
    fn populate_sans(conn: &mut PooledConnection<B>) {
        if conn.is_h2_or_h3()
            && conn.sans.is_empty()
            && let Some(der) = conn.peer_chain.as_deref().and_then(|chain| chain.first())
        {
            conn.sans = crate::tls::extract_sans_from_der(der);
        }
    }

    #[cfg(not(feature = "rustls"))]
    fn populate_sans(_conn: &mut PooledConnection<B>) {}

    //= references/rfc/rfc9110.txt#section-15.2.2
    //# The 101 (Switching Protocols) status code indicates that the server
    //# understands and is willing to comply with the client's request, via
    //# the Upgrade header field (Section 7.8), for a change in the
    //# application protocol being used on this connection.  The server MUST
    //# generate an Upgrade header field in the response that indicates which
    //# protocol(s) will be in effect after this response.
    //
    //= references/rfc/rfc9110.txt#section-15.5.22
    //# The 426 (Upgrade Required) status code indicates that the server
    //# refuses to perform the request using the current protocol but might
    //# be willing to do so after the client upgrades to a different
    //# protocol.  The server MUST send an Upgrade header field in a 426
    //# response to indicate the required protocol(s) (Section 7.8).
    fn is_handoff<RB>(resp: &Response<RB>, method: &http::Method) -> bool {
        resp.status() == http::StatusCode::SWITCHING_PROTOCOLS
            || (*method == http::Method::CONNECT
                && resp.status().is_success()
                && !matches!(
                    resp.version(),
                    http::Version::HTTP_2 | http::Version::HTTP_3
                ))
    }

    fn should_skip_checkin<RB>(resp: &Response<RB>, method: &http::Method) -> bool {
        Self::is_handoff(resp, method)
            || crate::message_framing::connection_close(resp.version(), resp.headers())
    }

    fn retain_stream_permit<M: ExecutionMode>(
        mut response: Response<ResponseBody<M>>,
        method: &http::Method,
        connection: &mut PooledConnection<B>,
    ) -> Response<ResponseBody<M>> {
        if *method == http::Method::CONNECT
            && response.status().is_success()
            && response.version() == http::Version::HTTP_2
        {
            response.attach_h2_upgrade_permit(connection.take_active_stream_permit());
        } else if matches!(
            connection.active_stream_permit,
            Some(crate::pool::ActiveStreamPermit::H2(_))
        ) && let Some(crate::pool::ActiveStreamPermit::H2(lease)) =
            connection.take_active_stream_permit()
        {
            return response.map_body(|body| lease.receive(body));
        }
        response
    }

    /// Reserve the initiating exchange before publishing a multiplexed sender.
    pub(super) fn share_multiplex(
        &self,
        key: &PoolKey,
        mut conn: PooledConnection<B>,
        reuse: bool,
    ) -> (PooledConnection<B>, impl Future<Output = ()> + use<B>) {
        let notify = self
            .pool
            .track_exchanges(key, &mut conn, !self.no_connection_reuse);
        if reuse {
            let permit = conn.take_active_stream_permit();
            let first = conn
                .clone_multiplex_sender(permit)
                .unwrap_or_else(|| unreachable!("only H2/H3 senders are shared"));
            conn.pool = std::sync::Weak::new();
            conn.key = None;
            self.checkin_connection(key.clone(), conn);
            return (first, notify);
        }
        (conn, notify)
    }

    /// Attach exchange accounting and split out the initiating stream sender
    /// for an unconfirmed 0-RTT HTTP/3 connection without publishing `base`
    /// into the shared pool or spawning its watcher yet.
    ///
    /// Keeps the budget temporarily reusable so an early-data rejection can
    /// recycle the first permit and acquire a 1-RTT retry permit before
    /// publication (even when `no_connection_reuse` is set).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn prepare_deferred_multiplex(
        &self,
        key: &PoolKey,
        mut conn: PooledConnection<B>,
    ) -> (PooledConnection<B>, PooledConnection<B>) {
        self.pool.attach_exchange_budget(key, &mut conn, true);
        let permit = conn.take_active_stream_permit();
        let first = conn
            .clone_multiplex_sender(permit)
            .unwrap_or_else(|| unreachable!("only H2/H3 senders are shared"));
        // Transfer active-slot ownership exclusively to `first` (matching
        // `share_multiplex`) so dropping an unpublished or non-reusable `base`
        // never double-decrements `inner.active[key]`.
        conn.pool = std::sync::Weak::new();
        conn.key = None;
        (first, conn)
    }

    pub(super) fn checkin_connection(
        &self,
        key: crate::pool::PoolKey,
        mut conn: PooledConnection<B>,
    ) {
        if conn.is_multiplex_clone {
            return;
        }
        Self::populate_sans(&mut conn);
        self.pool.checkin(key, conn);
    }

    pub(super) fn withdraw_rejected_sender(
        conn: &PooledConnection<B>,
        _uri: &Uri,
        _error: &AioductError,
    ) {
        #[cfg(feature = "tracing")]
        tracing::debug!(
            host = _uri.host().unwrap_or(""),
            error = %_error,
            recovery = "exact_request",
            "connection.pool.rejected_before_serialization"
        );
        conn.retire_multiplex_transport();
    }

    pub(super) fn is_stale_connection_error(err: &AioductError) -> bool {
        match err.unwrap_context() {
            AioductError::HttpProtocol(protocol) => protocol.is_stale_h1_h2_connection(),
            AioductError::Io(e) => matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ),
            _ => false,
        }
    }

    pub(super) fn stale_replay_reason(
        conn: &PooledConnection<B>,
        err: &AioductError,
    ) -> Option<ReplayReason> {
        if Self::is_h2_proven_unprocessed(conn) {
            return Some(ReplayReason::ProvenUnprocessed);
        }
        if Self::is_h2_goaway(conn, err) {
            return Some(ReplayReason::AmbiguousTransportFailure);
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if matches!(conn.conn, HttpConnection::H3(_)) {
            return match crate::h3_transport::replay_evidence(err) {
                Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed) => {
                    Some(ReplayReason::ProvenUnprocessed)
                }
                Some(crate::h3_transport::H3ReplayEvidence::VersionFallback) => {
                    Some(ReplayReason::VersionFallback)
                }
                Some(crate::h3_transport::H3ReplayEvidence::Ambiguous) | None => None,
            };
        }
        Self::is_stale_connection_error(err).then_some(ReplayReason::AmbiguousTransportFailure)
    }

    pub(super) fn is_h2_goaway(conn: &PooledConnection<B>, error: &AioductError) -> bool {
        let (HttpConnection::H2(sender), Some(protocol)) = (&conn.conn, error.http_protocol())
        else {
            return false;
        };
        protocol.is_remote_h2_goaway()
            || (protocol.is_h2_disconnect(sender.is_closed())
                && sender.control().remote_goaway().is_some())
    }

    /// Returns `true` only when `h2_transport` proved the stream never began
    /// peer processing (e.g. `RST_STREAM(REFUSED_STREAM)` prior to any `1xx`
    /// interim response, `GOAWAY` with `stream_id > last_stream_id`, or
    /// pre-open stream-ID exhaustion).
    pub(super) fn is_h2_proven_unprocessed(conn: &PooledConnection<B>) -> bool {
        matches!(conn.conn, HttpConnection::H2(_)) && conn.h2_stream_proven_unprocessed
    }

    pub(super) fn should_evict_after_send_failure(
        conn: &PooledConnection<B>,
        err: &AioductError,
    ) -> bool {
        if !conn.is_h2_or_h3() {
            return false;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if matches!(conn.conn, HttpConnection::H3(_)) {
            return crate::h3_transport::connection_is_unusable(err);
        }
        if err.is_tls() {
            return true;
        }
        Self::stale_replay_reason(conn, err).is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_stale_connection_error_pub(err: &AioductError) -> bool {
        Self::is_stale_connection_error(err)
    }

    pub(super) async fn send_on_connection<M: ExecutionMode>(
        conn: &mut PooledConnection<B>,
        mut request: http::Request<B>,
        url: Uri,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::error::AioductError>,
    {
        conn.h2_stream_proven_unprocessed = false;
        // Hyper can return even a fresh sender's request intact. Keep that
        // evidence for reserved 421 retries; box only this uncommon path.
        if request.extensions().get::<super::RetryDispatch>().is_some() {
            return Box::pin(Self::try_send_on_pooled_connection::<M>(conn, request, url))
                .await
                .map_err(PooledSendOutcome::into_error);
        }
        let _ = Self::finalize_deferred_request_headers(&mut request, conn)?;
        let _ = Self::prepare_request_target_for_connection(&mut request, conn, &url)?;

        #[cfg(feature = "tracing")]
        let proto = match &conn.conn {
            HttpConnection::H1(_) => "h1",
            HttpConnection::H2(_) => "h2",
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => "h3",
        };
        #[cfg(feature = "tracing")]
        tracing::trace!(
            protocol = proto,
            host = url.host().unwrap_or(""),
            "http.send.start"
        );

        let body_size = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| http_body::Body::size_hint(request.body()).exact())
            .unwrap_or(0);
        conn.record_request(body_size);

        Self::start_observed_attempt(&mut request, &url);

        let is_connect = request.method() == http::Method::CONNECT;
        let is_extended_connect = is_connect
            && request
                .extensions()
                .get::<crate::http2::Protocol>()
                .is_some();
        if is_extended_connect && matches!(&conn.conn, HttpConnection::H2(_)) {
            ensure_h2_extended_connect_supported(conn).await?;
        }
        if conn.is_h1() {
            conn.h1_request_close =
                crate::message_framing::connection_close(request.version(), request.headers());
        }
        let observed_handoff_request = crate::upgrade::HandoffRequest::capture(&request);
        let mut result = match &mut conn.conn {
            HttpConnection::H1(sender) => {
                let resp = sender.send_request(request).await?;
                let resp = resp.map(crate::response::ResponseBody::from_incoming);
                Ok(Response::new(resp, url))
            }
            HttpConnection::H2(sender) => {
                let request = request.map(|body| match conn.active_stream_permit.as_mut() {
                    Some(crate::pool::ActiveStreamPermit::H2(lease)) => lease.submit(body),
                    _ => crate::pool::H2Body::untracked(body),
                });
                let opened = match sender.send_request(request).await {
                    Ok(opened) => opened,
                    Err(outcome) => {
                        return Err(Self::record_h2_send_failure(conn, outcome).into_error());
                    }
                };
                let (parts, ()) = opened.response.into_parts();
                let resp = http::Response::from_parts(
                    parts,
                    crate::response::ResponseBody::from_h2(opened.body),
                );
                let mut response = Response::new(resp, url);
                if let Some(upgrade_io) = opened.upgrade {
                    response.attach_h2_upgrade(upgrade_io);
                }
                Ok(response)
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => Err(AioductError::Internal {
                message: "HTTP/3 request reached TCP send path",
            }),
        };

        if let (Ok(response), Some(request)) = (&mut result, observed_handoff_request)
            && let Some(metadata) = crate::upgrade::HandoffMetadata::selected(
                &request,
                response.version(),
                response.status(),
                response.headers(),
                || conn.metrics.association(),
            )
        {
            response.extensions_mut().insert(metadata);
        }

        //= references/rfc/rfc9110.txt#section-9.3.6
        //# A server MUST NOT send any Transfer-Encoding or Content-Length header
        //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
        //# ignore any Content-Length or Transfer-Encoding header fields received
        //# in a successful response to CONNECT.
        if let Ok(ref resp) = result
            && !(is_connect && resp.status().is_success())
            && let Some(len) = resp.content_length()
        {
            conn.record_bytes_received(len);
        }

        #[cfg(feature = "tracing")]
        if let Ok(ref resp) = result {
            tracing::trace!(status = resp.status().as_u16(), "http.send.done");
        }

        result
    }

    fn complete_h2_lease(permit: &mut Option<crate::pool::ActiveStreamPermit>) {
        if let Some(crate::pool::ActiveStreamPermit::H2(lease)) = permit {
            lease.complete();
        }
    }

    fn complete_unsent_h2_lease(conn: &mut PooledConnection<B>, error: &AioductError) {
        Self::complete_h2_lease(&mut conn.active_stream_permit);
        if error
            .http_protocol()
            .is_some_and(crate::HttpProtocolError::is_remote_h2_goaway)
        {
            conn.h2_stream_proven_unprocessed = true;
        }
    }

    /// Translate an `h2_transport` send failure into a [`PooledSendOutcome`],
    /// recording transport-proven unprocessed evidence and applying the
    /// pool's `H2Lease` completion policy in one place for both fresh and
    /// pooled HTTP/2 dispatches.
    fn record_h2_send_failure(
        conn: &mut PooledConnection<B>,
        outcome: H2SendOutcome<H2Body<B>>,
    ) -> PooledSendOutcome<B> {
        match outcome {
            H2SendOutcome::PreSubmitRejected { error, request } => {
                Self::complete_unsent_h2_lease(conn, &error);
                PooledSendOutcome::PreSubmitRejected {
                    error,
                    request: Box::new(request.map(H2Body::into_inner)),
                }
            }
            H2SendOutcome::Recovered { error, request } => {
                Self::complete_unsent_h2_lease(conn, &error);
                PooledSendOutcome::Recovered {
                    error,
                    request: Box::new(request.map(H2Body::into_inner)),
                }
            }
            H2SendOutcome::ProvenUnprocessed(error) => {
                conn.h2_stream_proven_unprocessed = true;
                // Peer `RST_STREAM(REFUSED_STREAM)` intentionally leaves
                // `H2Lease` uncompleted (`Release::Abandoned`) so an idle
                // refusing connection generation retires onto a fresh
                // connection/member while sibling streams keep running and
                // FIFO waiters retain priority. For `GOAWAY` and pre-open
                // stream-ID exhaustion the connection is already closing, so
                // completing the lease keeps `PoolStats::in_flight_requests`
                // accurate while sibling streams drain.
                let is_peer_refusal = error
                    .http_protocol()
                    .is_some_and(HttpProtocolError::is_remote_h2_refused_stream);
                if !is_peer_refusal {
                    Self::complete_h2_lease(&mut conn.active_stream_permit);
                }
                PooledSendOutcome::Failed(error)
            }
            H2SendOutcome::StreamRejected(error) => {
                Self::complete_h2_lease(&mut conn.active_stream_permit);
                PooledSendOutcome::Failed(error)
            }
            H2SendOutcome::Failed(error) => {
                // Leave `H2Lease` uncompleted (`Release::Abandoned`) so fatal
                // or unexpected peer stream resets retire the connection once
                // sibling streams drain.
                PooledSendOutcome::Failed(error)
            }
        }
    }

    pub(super) async fn try_send_on_pooled_connection<M: ExecutionMode>(
        conn: &mut PooledConnection<B>,
        mut request: http::Request<B>,
        url: Uri,
    ) -> Result<Response<ResponseBody<M>>, PooledSendOutcome<B>>
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::error::AioductError>,
    {
        conn.h2_stream_proven_unprocessed = false;
        if let HttpConnection::H2(sender) = &conn.conn
            && !sender.is_ready()
        {
            let error = sender.control().rejection_error();
            Self::complete_unsent_h2_lease(conn, &error);
            return Err(PooledSendOutcome::PreSubmitRejected {
                error,
                request: Box::new(request),
            });
        }
        let synthesized_te_connection = Self::finalize_deferred_request_headers(&mut request, conn)
            .map_err(PooledSendOutcome::Failed)?;
        let automatic_host = Self::prepare_request_target_for_connection(&mut request, conn, &url)
            .map_err(PooledSendOutcome::Failed)?;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        if matches!(&conn.conn, HttpConnection::H3(_)) {
            return Err(PooledSendOutcome::Failed(AioductError::Internal {
                message: "HTTP/3 request reached TCP pooled send path",
            }));
        }

        let body_size = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| http_body::Body::size_hint(request.body()).exact())
            .unwrap_or(0);

        Self::start_observed_attempt(&mut request, &url);
        let is_connect = request.method() == http::Method::CONNECT;
        let is_extended_connect = is_connect
            && request
                .extensions()
                .get::<crate::http2::Protocol>()
                .is_some();
        if is_extended_connect && matches!(&conn.conn, HttpConnection::H2(_)) {
            ensure_h2_extended_connect_supported(conn)
                .await
                .map_err(PooledSendOutcome::Failed)?;
        }
        if conn.is_h1() {
            conn.h1_request_close =
                crate::message_framing::connection_close(request.version(), request.headers());
        }
        let observed_handoff_request = crate::upgrade::HandoffRequest::capture(&request);
        let first_handoff = request
            .extensions()
            .get::<super::RetryDispatch>()
            .is_some_and(super::RetryDispatch::hand_to_hyper);
        let result = match &mut conn.conn {
            HttpConnection::H1(sender) => {
                match hyper_handoff(sender.try_send_request(request), first_handoff).await {
                    Ok(response) => {
                        let response = response.map(crate::response::ResponseBody::from_incoming);
                        Ok((response, None))
                    }
                    Err(mut error) => {
                        let request = error.take_message();
                        let error = AioductError::from(error.into_error());
                        match request {
                            Some(mut request) => {
                                strip_automatic_host(&mut request, &url, automatic_host);
                                strip_synthesized_te_connection(
                                    &mut request,
                                    synthesized_te_connection,
                                );
                                Err(PooledSendOutcome::Recovered {
                                    error,
                                    request: Box::new(request),
                                })
                            }
                            None => Err(PooledSendOutcome::Failed(error)),
                        }
                    }
                }
            }
            HttpConnection::H2(sender) => {
                let request = request.map(|body| match conn.active_stream_permit.as_mut() {
                    Some(crate::pool::ActiveStreamPermit::H2(lease)) => lease.submit(body),
                    _ => crate::pool::H2Body::untracked(body),
                });
                match h2_handoff(sender.try_send_request(request), first_handoff).await {
                    Ok(opened) => {
                        let (parts, ()) = opened.response.into_parts();
                        let response = http::Response::from_parts(
                            parts,
                            crate::response::ResponseBody::from_h2(opened.body),
                        );
                        Ok((response, opened.upgrade))
                    }
                    Err(outcome) => Err(Self::record_h2_send_failure(conn, outcome)),
                }
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => unreachable!("HTTP/3 is dispatched above"),
        };

        if !matches!(
            &result,
            Err(PooledSendOutcome::PreSubmitRejected { .. } | PooledSendOutcome::Recovered { .. })
        ) {
            conn.record_request(body_size);
        }
        let response = result.map(|(mut response, upgrade_io)| {
            if let Some(request) = observed_handoff_request
                && let Some(metadata) = crate::upgrade::HandoffMetadata::selected(
                    &request,
                    response.version(),
                    response.status(),
                    response.headers(),
                    || conn.metrics.association(),
                )
            {
                response.extensions_mut().insert(metadata);
            }
            let mut response = Response::new(response, url);
            if let Some(upgrade_io) = upgrade_io {
                response.attach_h2_upgrade(upgrade_io);
            }
            response
        });
        if let Ok(ref response) = response
            && !(is_connect && response.status().is_success())
            && let Some(len) = response.content_length()
        {
            conn.record_bytes_received(len);
        }
        response
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct PreparedH3SendHead {
    body_size: u64,
    metrics: std::sync::Arc<crate::pool::connection::ConnectionMetrics>,
    is_connect: bool,
    is_extended_connect: bool,
    observed_handoff_request: Option<crate::upgrade::HandoffRequest>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: http_body::Body<Data = bytes::Bytes, Error = AioductError> + 'static> HttpEngineCore<B> {
    fn prepare_h3_send_head(
        conn: &mut PooledConnection<B>,
        request: &mut http::Request<B>,
        url: &Uri,
    ) -> Result<PreparedH3SendHead, PooledSendOutcome<B>> {
        let _ = Self::finalize_deferred_request_headers(request, conn)
            .map_err(PooledSendOutcome::Failed)?;
        let _ = Self::prepare_request_target_for_connection(request, conn, url)
            .map_err(PooledSendOutcome::Failed)?;

        let protocol = request.extensions().get::<crate::Protocol>();
        // Validate the final HTTP/3 request head before emitting attempt
        // observations or opening a QUIC stream (RFC 9114 §§3.1.2, 4.2, 4.3.1,
        // 4.4; RFC 9220 §3).
        crate::h3_proto::headers::validate_h3_request_head(
            request.method(),
            request.uri(),
            request.headers(),
            protocol,
            http_body::Body::size_hint(request.body()).exact(),
        )
        .map_err(PooledSendOutcome::Failed)?;

        #[cfg(feature = "tracing")]
        tracing::trace!(
            protocol = "h3",
            host = url.host().unwrap_or(""),
            "http.send.start"
        );

        let body_size = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| http_body::Body::size_hint(request.body()).exact())
            .unwrap_or(0);
        let metrics = conn.metrics.clone();
        let is_connect = request.method() == http::Method::CONNECT;
        let is_extended_connect = is_connect && protocol.is_some();

        Self::start_observed_attempt(request, url);
        let observed_handoff_request = crate::upgrade::HandoffRequest::capture(request);

        Ok(PreparedH3SendHead {
            body_size,
            metrics,
            is_connect,
            is_extended_connect,
            observed_handoff_request,
        })
    }

    fn take_h3_lease(
        conn: &mut PooledConnection<B>,
    ) -> Option<std::sync::Arc<crate::pool::H3Lease>> {
        match conn.take_active_stream_permit() {
            Some(crate::pool::ActiveStreamPermit::H3(lease)) => Some(lease),
            permit => {
                conn.active_stream_permit = permit;
                None
            }
        }
    }

    fn finish_h3_send<RB>(
        conn: &mut PooledConnection<B>,
        is_connect: bool,
        observed_handoff_request: Option<crate::upgrade::HandoffRequest>,
        result: &mut Result<Response<RB>, PooledSendOutcome<B>>,
    ) {
        if let (Ok(response), Some(handoff_req)) = (result.as_mut(), observed_handoff_request)
            && let Some(metadata) = crate::upgrade::HandoffMetadata::selected(
                &handoff_req,
                response.version(),
                response.status(),
                response.headers(),
                || conn.metrics.association(),
            )
        {
            response.extensions_mut().insert(metadata);
        }

        //= references/rfc/rfc9110.txt#section-9.3.6
        //# A server MUST NOT send any Transfer-Encoding or Content-Length header
        //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
        //# ignore any Content-Length or Transfer-Encoding header fields received
        //# in a successful response to CONNECT.
        if let Ok(response) = result.as_ref()
            && !(is_connect && response.status().is_success())
            && let Some(length) = response.content_length()
        {
            conn.record_bytes_received(length);
        }

        #[cfg(feature = "tracing")]
        if let Ok(response) = result.as_ref() {
            tracing::trace!(status = response.status().as_u16(), "http.send.done");
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl HttpEngineCore<crate::body::BoxBodySend> {
    pub(super) async fn send_on_connection_send<R>(
        conn: &mut PooledConnection<crate::body::BoxBodySend>,
        request: http::Request<crate::body::BoxBodySend>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
    ) -> Result<Response, AioductError>
    where
        R: crate::runtime::RuntimePoll,
    {
        if !matches!(conn.conn, HttpConnection::H3(_)) {
            return Self::send_on_connection(conn, request, url).await;
        }
        Self::send_h3::<R>(conn, request, url, write_timeout, false)
            .await
            .map_err(PooledSendOutcome::into_error)
    }

    fn send_h3<'a, R: crate::runtime::RuntimePoll>(
        conn: &'a mut PooledConnection<crate::body::BoxBodySend>,
        mut request: http::Request<crate::body::BoxBodySend>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
        enable_recovery: bool,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Response, PooledSendOutcome<crate::body::BoxBodySend>>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let PreparedH3SendHead {
                body_size,
                metrics,
                is_connect,
                is_extended_connect,
                observed_handoff_request,
            } = Self::prepare_h3_send_head(conn, &mut request, &url)?;
            if is_extended_connect {
                ensure_h3_extended_connect_supported(conn)
                    .await
                    .map_err(PooledSendOutcome::Failed)?;
            }
            let lease = Self::take_h3_lease(conn);
            let HttpConnection::H3(sender) = &mut conn.conn else {
                unreachable!("HTTP/3 connection changed during dispatch")
            };
            let mut result = if enable_recovery {
                crate::h3_transport::send_request_pooled::<R, _>(
                    sender,
                    request,
                    url,
                    write_timeout,
                    lease,
                    move || metrics.record_request(body_size),
                )
                .await
                .map_err(|outcome| match outcome {
                    crate::h3_transport::H3SendOutcome::Recovered { error, request } => {
                        PooledSendOutcome::Recovered { error, request }
                    }
                    crate::h3_transport::H3SendOutcome::ZeroRttRejected => {
                        PooledSendOutcome::ZeroRttRejected
                    }
                    crate::h3_transport::H3SendOutcome::Failed(error) => {
                        PooledSendOutcome::Failed(error)
                    }
                })
            } else {
                crate::h3_transport::send_request::<R, _>(
                    sender,
                    request,
                    url,
                    write_timeout,
                    lease,
                    move || metrics.record_request(body_size),
                )
                .await
                .map_err(PooledSendOutcome::Failed)
            };
            Self::finish_h3_send(conn, is_connect, observed_handoff_request, &mut result);
            result
        })
    }

    pub(super) async fn try_send_on_pooled_connection_send<R>(
        conn: &mut PooledConnection<crate::body::BoxBodySend>,
        request: http::Request<crate::body::BoxBodySend>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
    ) -> Result<Response, PooledSendOutcome<crate::body::BoxBodySend>>
    where
        R: crate::runtime::RuntimePoll,
    {
        if matches!(conn.conn, HttpConnection::H3(_)) {
            return Self::send_h3::<R>(conn, request, url, write_timeout, true).await;
        }
        Self::try_send_on_pooled_connection(conn, request, url).await
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
type LocalH3SendFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    Response<ResponseBody<crate::mode::LocalMode>>,
                    PooledSendOutcome<crate::body::BoxBodyLocal>,
                >,
            > + 'a,
    >,
>;

#[cfg(all(feature = "http3", feature = "rustls"))]
impl HttpEngineCore<crate::body::BoxBodyLocal> {
    pub(super) async fn send_on_connection_local<R>(
        conn: &mut PooledConnection<crate::body::BoxBodyLocal>,
        request: http::Request<crate::body::BoxBodyLocal>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
    ) -> Result<Response<ResponseBody<crate::mode::LocalMode>>, AioductError>
    where
        R: crate::runtime::RuntimeLocal,
    {
        if !matches!(conn.conn, HttpConnection::H3(_)) {
            return Self::send_on_connection::<crate::mode::LocalMode>(conn, request, url).await;
        }
        Self::send_h3_local::<R>(conn, request, url, write_timeout, false)
            .await
            .map_err(PooledSendOutcome::into_error)
    }

    fn send_h3_local<'a, R: crate::runtime::RuntimeLocal>(
        conn: &'a mut PooledConnection<crate::body::BoxBodyLocal>,
        mut request: http::Request<crate::body::BoxBodyLocal>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
        enable_recovery: bool,
    ) -> LocalH3SendFuture<'a> {
        Box::pin(async move {
            let PreparedH3SendHead {
                body_size,
                metrics,
                is_connect,
                is_extended_connect,
                observed_handoff_request,
            } = Self::prepare_h3_send_head(conn, &mut request, &url)?;
            if is_extended_connect {
                ensure_h3_extended_connect_supported(conn)
                    .await
                    .map_err(PooledSendOutcome::Failed)?;
            }
            let lease = Self::take_h3_lease(conn);
            let HttpConnection::H3(sender) = &mut conn.conn else {
                unreachable!("HTTP/3 connection changed during dispatch")
            };
            let mut result = if enable_recovery {
                crate::h3_transport::send_request_pooled_local::<R, _>(
                    sender,
                    request,
                    url,
                    write_timeout,
                    lease,
                    move || metrics.record_request(body_size),
                )
                .await
                .map_err(|outcome| match outcome {
                    crate::h3_transport::H3SendOutcome::Recovered { error, request } => {
                        PooledSendOutcome::Recovered { error, request }
                    }
                    crate::h3_transport::H3SendOutcome::ZeroRttRejected => {
                        PooledSendOutcome::ZeroRttRejected
                    }
                    crate::h3_transport::H3SendOutcome::Failed(error) => {
                        PooledSendOutcome::Failed(error)
                    }
                })
            } else {
                crate::h3_transport::send_request_local::<R, _>(
                    sender,
                    request,
                    url,
                    write_timeout,
                    lease,
                    move || metrics.record_request(body_size),
                )
                .await
                .map_err(PooledSendOutcome::Failed)
            };
            Self::finish_h3_send(conn, is_connect, observed_handoff_request, &mut result);
            result
        })
    }

    pub(super) async fn try_send_on_pooled_connection_local<R>(
        conn: &mut PooledConnection<crate::body::BoxBodyLocal>,
        request: http::Request<crate::body::BoxBodyLocal>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
    ) -> Result<
        Response<ResponseBody<crate::mode::LocalMode>>,
        PooledSendOutcome<crate::body::BoxBodyLocal>,
    >
    where
        R: crate::runtime::RuntimeLocal,
    {
        if matches!(conn.conn, HttpConnection::H3(_)) {
            return Self::send_h3_local::<R>(conn, request, url, write_timeout, true).await;
        }
        Self::try_send_on_pooled_connection::<crate::mode::LocalMode>(conn, request, url).await
    }
}

fn prepare_automatic_host<B>(
    request: &mut http::Request<B>,
    full_uri: &Uri,
    is_h1: bool,
) -> Result<AutomaticHost, AioductError> {
    // Forwarding owns its authority/Host policy, including authority-omitted
    // targets. Do not synthesize headers on top of that policy.
    if is_h1
        && !request.headers().contains_key(http::header::HOST)
        && request
            .extensions()
            .get::<crate::forward::dispatch_plan::ForwardSigningTarget>()
            .is_none()
        && let Some(authority) = full_uri.authority()
    {
        let host = http::HeaderValue::from_str(authority.as_str()).map_err(|error| {
            AioductError::InvalidHeader(format!("invalid Host authority: {error}"))
        })?;
        request.headers_mut().insert(http::header::HOST, host);
        return Ok(AutomaticHost::Synthesized);
    }
    Ok(AutomaticHost::None)
}

fn strip_automatic_host<B>(
    request: &mut http::Request<B>,
    full_uri: &Uri,
    automatic_host: AutomaticHost,
) {
    if automatic_host == AutomaticHost::Synthesized
        && let Some(authority) = full_uri.authority()
        && request
            .headers()
            .get(http::header::HOST)
            .map(http::HeaderValue::as_bytes)
            == Some(authority.as_str().as_bytes())
        && request.headers().get_all(http::header::HOST).iter().count() == 1
    {
        request.headers_mut().remove(http::header::HOST);
    }
}

fn strip_synthesized_te_connection<B>(
    request: &mut http::Request<B>,
    synthesized_te_connection: SynthesizedTeConnection,
) {
    if synthesized_te_connection == SynthesizedTeConnection::StripConnection
        && request
            .headers()
            .get(http::header::CONNECTION)
            .map(http::HeaderValue::as_bytes)
            == Some(b"TE")
        && request
            .headers()
            .get_all(http::header::CONNECTION)
            .iter()
            .count()
            == 1
    {
        request.headers_mut().remove(http::header::CONNECTION);
    }
}

//= references/rfc/rfc8441.txt#section-3
//# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
//# client MAY use the Extended CONNECT as defined in this document when
//# creating new streams.
async fn ensure_h2_extended_connect_supported<B>(
    conn: &PooledConnection<B>,
) -> Result<(), AioductError> {
    let HttpConnection::H2(sender) = &conn.conn else {
        return Ok(());
    };
    match sender.wait_connect_protocol().await {
        crate::h2_proto::settings::PeerConnectProtocolState::Enabled => Ok(()),
        crate::h2_proto::settings::PeerConnectProtocolState::Disabled => {
            Err(AioductError::Unsupported(
                "HTTP/2 peer did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1".to_owned(),
            ))
        }
        crate::h2_proto::settings::PeerConnectProtocolState::Invalid => {
            Err(AioductError::Unsupported(
                "HTTP/2 peer sent an invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value".to_owned(),
            ))
        }
        // Connection closed before an initial SETTINGS frame arrived; let the
        // subsequent send surface the underlying transport error.
        crate::h2_proto::settings::PeerConnectProtocolState::Pending => Ok(()),
    }
}

//= references/rfc/rfc8441.txt#section-3
//# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
//# client MAY use the Extended CONNECT as defined in this document when
//# creating new streams.
//
//= references/rfc/rfc9220.txt#section-3
//# The semantics of the pseudo-header fields and setting are identical
//# to those in HTTP/2 as defined in [RFC8441].  Appendix A.3 of [HTTP/3]
//# requires that HTTP/3 settings be registered separately for HTTP/3.
//# The SETTINGS_ENABLE_CONNECT_PROTOCOL value is 0x08 (decimal 8), as in
//# HTTP/2.
#[cfg(all(feature = "http3", feature = "rustls"))]
async fn ensure_h3_extended_connect_supported<B>(
    conn: &PooledConnection<B>,
) -> Result<(), AioductError> {
    let HttpConnection::H3(sender) = &conn.conn else {
        return Ok(());
    };
    match sender.wait_connect_protocol().await {
        Some(true) | None => Ok(()),
        Some(false) => Err(AioductError::Unsupported(
            "HTTP/3 peer did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1".to_owned(),
        )),
    }
}

//= references/rfc/rfc9110.txt#section-9.3.6
//# CONNECT uses a special form of request target, unique to this method,
//# consisting of only the host and port number of the tunnel
//# destination, separated by a colon.  There is no default port; a
//# client MUST send the port number even if the CONNECT request is based
//# on a URI reference that contains an authority component with an
//# elided port (Section 4.1).
//
//= references/rfc/rfc9113.txt#section-8.5
//# A CONNECT request that does not conform to these restrictions is
//# malformed (Section 8.1.1).
fn connect_authority_target(request_uri: &Uri, full_uri: &Uri) -> Result<String, AioductError> {
    if request_uri.scheme().is_none()
        && let Some(authority) = request_uri.authority()
    {
        if request_uri.path_and_query().is_some() {
            return Err(AioductError::InvalidUrl(
                "CONNECT authority-form target must not include a path or query".to_owned(),
            ));
        }
        crate::forward::validate_connect_authority(authority)?;
        return Ok(authority.as_str().to_owned());
    }

    let (authority, scheme) = if let Some(authority) = request_uri.authority() {
        (
            authority,
            request_uri.scheme().or_else(|| full_uri.scheme()),
        )
    } else if let Some(authority) = full_uri.authority() {
        (authority, full_uri.scheme())
    } else {
        return Err(AioductError::InvalidUrl(
            "CONNECT request is missing authority".to_owned(),
        ));
    };

    if authority.as_str().contains('@') {
        return Err(AioductError::InvalidUrl(
            "CONNECT authority must not contain userinfo".to_owned(),
        ));
    }

    let port = match authority.port_u16() {
        Some(0) => {
            return Err(AioductError::InvalidUrl(format!(
                "invalid port 0 in CONNECT authority `{authority}`"
            )));
        }
        Some(port) => port,
        None if authority.as_str() != authority.host() => {
            return Err(AioductError::InvalidUrl(format!(
                "invalid port in CONNECT authority `{authority}`"
            )));
        }
        None => match scheme.map(http::uri::Scheme::as_str) {
            Some(s) if s.eq_ignore_ascii_case("http") => 80,
            Some(s) if s.eq_ignore_ascii_case("https") => 443,
            _ => {
                return Err(AioductError::InvalidUrl(
                    "CONNECT request target requires an explicit port".to_owned(),
                ));
            }
        },
    };

    let raw_host = authority.host();
    let host = raw_host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(raw_host);
    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn prepare_h1_request_target<B>(
    request: &mut http::Request<B>,
    full_uri: &Uri,
) -> Result<(), AioductError> {
    if request.method() == http::Method::CONNECT {
        if request
            .extensions()
            .get::<crate::http2::Protocol>()
            .is_some()
        {
            return Err(AioductError::Unsupported(
                "extended CONNECT requires HTTP/2 or HTTP/3".to_owned(),
            ));
        }
        let authority = connect_authority_target(request.uri(), full_uri)?;
        *request.uri_mut() = Uri::builder()
            .authority(authority.as_str())
            .build()
            .map_err(|error| {
                AioductError::InvalidUrl(format!("invalid CONNECT authority: {error}"))
            })?;
        return Ok(());
    }
    if request.uri().scheme().is_some() {
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/")
            .parse::<Uri>()
            .map_err(|error| {
                AioductError::InvalidUrl(format!("invalid HTTP/1 request target: {error}"))
            })?;
        *request.uri_mut() = target;
    }
    Ok(())
}

fn prepare_h2_or_h3_request_target<B>(
    request: &mut http::Request<B>,
    full_uri: &Uri,
    version: http::Version,
) -> Result<(), AioductError> {
    if request.method() == http::Method::CONNECT {
        //= references/rfc/rfc8441.txt#section-4
        //# o  A new pseudo-header field :protocol MAY be included on request
        //#    HEADERS indicating the desired protocol to be spoken on the tunnel
        //#    created by CONNECT.  The pseudo-header field is single valued and
        //#    contains a value from the "Hypertext Transfer Protocol (HTTP)
        //#    Upgrade Token Registry" located at
        //#    <https://www.iana.org/assignments/http-upgrade-tokens/>
        //
        //= references/rfc/rfc8441.txt#section-4
        //# o  On requests that contain the :protocol pseudo-header field, the
        //#    :scheme and :path pseudo-header fields of the target URI (see
        //#    Section 5) MUST also be included.
        if let Some(protocol) = request.extensions().get::<crate::http2::Protocol>() {
            if !matches!(version, http::Version::HTTP_2 | http::Version::HTTP_3) {
                return Err(AioductError::Unsupported(
                    "extended CONNECT requires HTTP/2 or HTTP/3".to_owned(),
                ));
            }
            if !crate::http_field::is_token(protocol.as_str()) {
                return Err(AioductError::InvalidHeader(
                    "extended CONNECT :protocol must be a non-empty HTTP token".to_owned(),
                ));
            }
            if request.uri().scheme().is_none()
                && request.uri().authority().is_none()
                && request.uri().path().starts_with('/')
                && full_uri.scheme().is_some()
                && full_uri.authority().is_some()
            {
                let mut parts = full_uri.clone().into_parts();
                parts.path_and_query = request.uri().path_and_query().cloned();
                *request.uri_mut() = Uri::from_parts(parts).map_err(|error| {
                    AioductError::InvalidUrl(format!("invalid extended CONNECT target: {error}"))
                })?;
            }
            if request.uri().scheme().is_none()
                || request.uri().authority().is_none()
                || request
                    .uri()
                    .path_and_query()
                    .is_none_or(|pq| !pq.as_str().starts_with('/'))
            {
                return Err(AioductError::InvalidUrl(
                    "extended CONNECT requires :scheme, :authority, and :path".to_owned(),
                ));
            }
            if version == http::Version::HTTP_2 {
                crate::forward::validate_h2_authority_and_host(request.uri(), request.headers())?;
            }
            return Ok(());
        }
        //= references/rfc/rfc9113.txt#section-8.5
        //# *  The ":method" pseudo-header field is set to CONNECT.
        //#
        //# *  The ":scheme" and ":path" pseudo-header fields MUST be omitted.
        //#
        //# *  The ":authority" pseudo-header field contains the host and port to
        //#    connect to (equivalent to the authority-form of the request-target
        //#    of CONNECT requests; see Section 3.2.3 of [HTTP/1.1]).
        let authority = connect_authority_target(request.uri(), full_uri)?;
        *request.uri_mut() = Uri::builder()
            .authority(authority.as_str())
            .build()
            .map_err(|error| {
                AioductError::InvalidUrl(format!("invalid CONNECT authority: {error}"))
            })?;
        if version == http::Version::HTTP_2 {
            crate::forward::validate_h2_authority_and_host(request.uri(), request.headers())?;
        }
        return Ok(());
    }
    if request.uri().scheme().is_some() {
        if version == http::Version::HTTP_2 {
            crate::forward::validate_h2_authority_and_host(request.uri(), request.headers())?;
        }
        return Ok(());
    }
    if request.uri().path() == "*" {
        if request.method() == http::Method::OPTIONS
            && version == http::Version::HTTP_2
            && request.version() == http::Version::HTTP_11
        {
            if full_uri.scheme() != Some(&http::uri::Scheme::HTTP) {
                return Err(AioductError::Unsupported(
                    "authority-omitted OPTIONS * requires an HTTP scheme for HTTP/2 translation"
                        .to_owned(),
                ));
            }
            // h2's HTTP/1 translation mode supplies `:scheme = http` while
            // preserving `:path = *` and omitting `:authority`.
            return Ok(());
        }
        return Err(AioductError::Unsupported(format!(
            "OPTIONS * cannot be represented with complete pseudo-headers by the {version:?} transport"
        )));
    }

    let mut parts = full_uri.clone().into_parts();
    parts.path_and_query = request.uri().path_and_query().cloned();
    *request.uri_mut() = Uri::from_parts(parts).map_err(|error| {
        AioductError::InvalidUrl(format!("invalid {version:?} request target: {error}"))
    })?;
    if version == http::Version::HTTP_2 {
        crate::forward::validate_h2_authority_and_host(request.uri(), request.headers())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod recovery_tests;

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod conn_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod deadline_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod h1_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod helpers_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod mock_io_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod observe_fuzz_shim;
