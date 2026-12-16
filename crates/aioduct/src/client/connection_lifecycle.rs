use http::Uri;

use crate::error::AioductError;
use crate::mode::{ExecutionMode, SendMode};
use crate::pool::{HttpConnection, PoolKey, PooledConnection};
use crate::response::{Response, ResponseBody};

use super::replay::ReplayReason;
use super::request_replay::ReplayableRequestHead;

#[allow(
    clippy::large_enum_variant,
    reason = "Return successful responses without a heap allocation"
)]
pub(super) enum DispatchOutcome<B, M: ExecutionMode = SendMode> {
    Response(Response<ResponseBody<M>>),
    Retry(http::Request<B>),
    RecoverH2(H2Recovery),
}

/// Re-enter admission after releasing the original H2 connection and exchange handles.
pub(super) struct H2Recovery {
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
pub(crate) use h1::{H1Body, LocalH1Returns, SendH1Returns};

// A request recovered before serialization can be retried on another protocol.
// Track only whether this attempt synthesized an HTTP/1 Host header so
// explicit and signed fields stay intact without allocating Extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AutomaticHost {
    None,
    Synthesized,
}

pub(super) enum PooledSendError<B> {
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    Failed(AioductError),
}

impl<B> PooledSendError<B> {
    pub(super) fn into_error(self) -> AioductError {
        match self {
            Self::Recovered { error, .. } | Self::Failed(error) => error,
        }
    }
}

impl<B> From<AioductError> for PooledSendError<B> {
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

use super::HttpEngineCore;

// ── Shared helpers (no runtime/connector bounds) ─────────────────────────────

#[derive(Clone, Copy)]
struct ObservationAttemptStarted;

impl<B: 'static> HttpEngineCore<B> {
    pub(crate) fn start_observed_attempt(
        request: &mut http::Request<B>,
        uri: &http::Uri,
        local_observer: &impl crate::observer::AttemptStartObserver,
    ) {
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
            .get::<crate::observer::SendAttemptObserver>()
        {
            observer.started(attempt, request.method(), uri);
        }
        if let Some(at) = local_observer.start_time() {
            local_observer.started(attempt, request.method(), uri, at);
        }
    }

    pub(super) fn finalize_deferred_request_headers<ReqBody>(
        request: &mut http::Request<ReqBody>,
        connection: &PooledConnection<B>,
    ) -> Result<(), AioductError> {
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
                        crate::forward::restore_h1_te_trailers(request.headers_mut());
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
        Ok(())
    }

    pub(super) fn prepare_request_target_for_connection<ReqBody>(
        request: &mut http::Request<ReqBody>,
        connection: &PooledConnection<B>,
        full_uri: &Uri,
    ) -> Result<AutomaticHost, AioductError> {
        let automatic_host = prepare_automatic_host(request, full_uri, connection.is_h1())?;
        match &connection.conn {
            HttpConnection::H1(_) => prepare_h1_request_target(request)?,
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
                && resp.version() != http::Version::HTTP_2)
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
            response.attach_h2_upgrade(connection.take_active_stream_permit());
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
        match err {
            AioductError::Hyper(e) => {
                if e.is_canceled() || e.is_closed() || e.is_incomplete_message() {
                    return true;
                }

                use std::error::Error as _;
                if let Some(io_err) = e.source().and_then(|s| s.downcast_ref::<std::io::Error>()) {
                    return matches!(
                        io_err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionAborted
                    );
                }
                false
            }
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
        // Hyper can also return a connection-wide GOAWAY after submitting the
        // request. Its public error does not carry the stream cutoff (RFC 9113 §6.8).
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
                // RemoteClosing remains ambiguous until upstream h3 exposes a
                // validated GOAWAY/request-stream boundary.
                Some(crate::h3_transport::H3ReplayEvidence::Ambiguous) | None => None,
            };
        }
        Self::is_stale_connection_error(err).then_some(ReplayReason::AmbiguousTransportFailure)
    }

    pub(super) fn is_h2_goaway(conn: &PooledConnection<B>, error: &AioductError) -> bool {
        let (HttpConnection::H2(sender), AioductError::Hyper(hyper)) = (&conn.conn, error) else {
            return false;
        };
        remote_h2_error(error).is_some_and(h2::Error::is_go_away)
            || (h2_disconnect(hyper, sender.is_closed())
                && conn
                    .task_group
                    .as_ref()
                    .and_then(|group| group.h2_driver())
                    .is_some_and(|exit| exit.remote_goaway()))
    }

    pub(super) fn is_h2_refusal(conn: &PooledConnection<B>, error: &AioductError) -> bool {
        matches!(conn.conn, HttpConnection::H2(_))
            && remote_h2_error(error)
                .is_some_and(|e| e.is_reset() && e.reason() == Some(h2::Reason::REFUSED_STREAM))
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
        Self::stale_replay_reason(conn, err).is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_stale_connection_error_pub(err: &AioductError) -> bool {
        Self::is_stale_connection_error(err)
    }

    pub(super) async fn send_on_connection<
        M: ExecutionMode,
        A: crate::observer::AttemptStartObserver,
    >(
        conn: &mut PooledConnection<B>,
        mut request: http::Request<B>,
        url: Uri,
        attempt_observer: A,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::error::AioductError>,
    {
        // Hyper can return even a fresh sender's request intact. Keep that
        // evidence for reserved 421 retries; box only this uncommon path.
        if request.extensions().get::<super::RetryDispatch>().is_some() {
            return Box::pin(Self::try_send_on_pooled_connection::<M, _>(
                conn,
                request,
                url,
                attempt_observer,
            ))
            .await
            .map_err(PooledSendError::into_error);
        }
        Self::finalize_deferred_request_headers(&mut request, conn)?;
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

        Self::start_observed_attempt(&mut request, &url, &attempt_observer);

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
                let request_method = request.method().clone();
                let request = request.map(|body| match conn.active_stream_permit.as_mut() {
                    Some(crate::pool::ActiveStreamPermit::H2(lease)) => lease.submit(body),
                    _ => crate::pool::H2Body::untracked(body),
                });
                let resp = match sender.send_request(request).await {
                    Ok(response) => response,
                    Err(error) => {
                        if let Some(exit) = h2_disconnect_driver(
                            &error,
                            sender.is_closed(),
                            conn.task_group.as_ref(),
                        ) {
                            exit.wait().await;
                        }
                        return Err(AioductError::Hyper(error));
                    }
                };
                if let Err(error) = validate_h2_connect_tunnel_response(&request_method, &resp) {
                    conn.retire_multiplex_transport();
                    Err(error)
                } else {
                    let resp = resp.map(crate::response::ResponseBody::from_incoming);
                    Ok(Response::new(resp, url))
                }
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => Err(AioductError::Unsupported(
                "HTTP/3 dispatch requires a Send runtime".to_owned(),
            )),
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

        if let Ok(ref resp) = result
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

    pub(super) async fn try_send_on_pooled_connection<
        M: ExecutionMode,
        A: crate::observer::AttemptStartObserver,
    >(
        conn: &mut PooledConnection<B>,
        mut request: http::Request<B>,
        url: Uri,
        attempt_observer: A,
    ) -> Result<Response<ResponseBody<M>>, PooledSendError<B>>
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::error::AioductError>,
    {
        Self::finalize_deferred_request_headers(&mut request, conn)
            .map_err(PooledSendError::Failed)?;
        let automatic_host = Self::prepare_request_target_for_connection(&mut request, conn, &url)
            .map_err(PooledSendError::Failed)?;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        if matches!(&conn.conn, HttpConnection::H3(_)) {
            return Err(PooledSendError::Failed(AioductError::Unsupported(
                "HTTP/3 dispatch requires a Send runtime".to_owned(),
            )));
        }

        let body_size = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| http_body::Body::size_hint(request.body()).exact())
            .unwrap_or(0);

        Self::start_observed_attempt(&mut request, &url, &attempt_observer);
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
                    Ok(response) => Ok(response),
                    Err(mut error) => {
                        let request = error.take_message();
                        let error = AioductError::Hyper(error.into_error());
                        match request {
                            Some(mut request) => {
                                strip_automatic_host(&mut request, &url, automatic_host);
                                Err(PooledSendError::Recovered {
                                    error,
                                    request: Box::new(request),
                                })
                            }
                            None => Err(PooledSendError::Failed(error)),
                        }
                    }
                }
            }
            HttpConnection::H2(sender) => {
                let request_method = request.method().clone();
                let request = request.map(|body| match conn.active_stream_permit.as_mut() {
                    Some(crate::pool::ActiveStreamPermit::H2(lease)) => lease.submit(body),
                    _ => crate::pool::H2Body::untracked(body),
                });
                match hyper_handoff(sender.try_send_request(request), first_handoff).await {
                    Ok(response) => {
                        if let Err(error) =
                            validate_h2_connect_tunnel_response(&request_method, &response)
                        {
                            conn.retire_multiplex_transport();
                            Err(PooledSendError::Failed(error))
                        } else {
                            Ok(response)
                        }
                    }
                    Err(mut error) => {
                        let request = error.take_message();
                        let error = error.into_error();
                        if request.is_none()
                            && let Some(exit) = h2_disconnect_driver(
                                &error,
                                sender.is_closed(),
                                conn.task_group.as_ref(),
                            )
                        {
                            exit.wait().await;
                        }
                        let error = AioductError::Hyper(error);
                        match request {
                            Some(request) => {
                                if let Some(crate::pool::ActiveStreamPermit::H2(lease)) =
                                    &mut conn.active_stream_permit
                                {
                                    lease.complete();
                                }
                                Err(PooledSendError::Recovered {
                                    error,
                                    request: Box::new(request.map(crate::pool::H2Body::into_inner)),
                                })
                            }
                            None => Err(PooledSendError::Failed(error)),
                        }
                    }
                }
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => unreachable!("HTTP/3 is dispatched above"),
        };

        if !matches!(&result, Err(PooledSendError::Recovered { .. })) {
            conn.record_request(body_size);
        }
        let response = result.map(|mut response| {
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
            let response = response.map(crate::response::ResponseBody::from_incoming);
            Response::new(response, url)
        });
        if let Ok(ref response) = response
            && let Some(len) = response.content_length()
        {
            conn.record_bytes_received(len);
        }
        response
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
            return Self::send_on_connection(
                conn,
                request,
                url,
                crate::observer::NoopAttemptStartObserver,
            )
            .await;
        }
        Self::send_h3::<R>(conn, request, url, write_timeout, None).await
    }

    async fn send_h3<R: crate::runtime::RuntimePoll>(
        conn: &mut PooledConnection<crate::body::BoxBodySend>,
        mut request: http::Request<crate::body::BoxBodySend>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
        return_to: Option<crate::h3_transport::ReturnRequest>,
    ) -> Result<Response, AioductError> {
        Self::finalize_deferred_request_headers(&mut request, conn)?;
        let _ = Self::prepare_request_target_for_connection(&mut request, conn, &url)?;

        // Validate the final wire authority before h3 builds HEADERS. h3 0.0.8
        // turns a local authority/Host conflict into a connection-wide error.
        let mut hosts = request.headers().get_all(http::header::HOST).iter();
        match (request.uri().authority(), hosts.next()) {
            (None, None) => {
                return Err(AioductError::InvalidHeader(
                    "HTTP/3 request requires an authority or Host field".to_owned(),
                ));
            }
            (_, Some(host)) if host.is_empty() || hosts.next().is_some() => {
                return Err(AioductError::InvalidHeader(
                    "HTTP/3 Host must be a single nonempty field".to_owned(),
                ));
            }
            (Some(authority), Some(host)) if authority.as_str().as_bytes() != host.as_bytes() => {
                return Err(AioductError::InvalidHeader(
                    "HTTP/3 authority and Host field disagree".to_owned(),
                ));
            }
            _ => {}
        }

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

        Self::start_observed_attempt(
            &mut request,
            &url,
            &crate::observer::NoopAttemptStartObserver,
        );

        let lease = match conn.take_active_stream_permit() {
            Some(crate::pool::ActiveStreamPermit::H3(lease)) => Some(lease),
            permit => {
                conn.active_stream_permit = permit;
                None
            }
        };
        let HttpConnection::H3(sender) = &mut conn.conn else {
            unreachable!("HTTP/3 connection changed during dispatch")
        };
        let result = crate::h3_transport::send_request::<R, _>(
            sender,
            request,
            url,
            write_timeout,
            lease,
            return_to,
            move || metrics.record_request(body_size),
        )
        .await;

        if let Ok(ref response) = result
            && let Some(length) = response.content_length()
        {
            conn.record_bytes_received(length);
        }

        #[cfg(feature = "tracing")]
        if let Ok(ref response) = result {
            tracing::trace!(status = response.status().as_u16(), "http.send.done");
        }

        result
    }

    pub(super) async fn try_send_on_pooled_connection_send<R>(
        conn: &mut PooledConnection<crate::body::BoxBodySend>,
        request: http::Request<crate::body::BoxBodySend>,
        url: Uri,
        write_timeout: Option<std::time::Duration>,
    ) -> Result<Response, PooledSendError<crate::body::BoxBodySend>>
    where
        R: crate::runtime::RuntimePoll,
    {
        if matches!(conn.conn, HttpConnection::H3(_)) {
            let (return_to, recovered) = futures_channel::oneshot::channel();
            return match Self::send_h3::<R>(conn, request, url, write_timeout, Some(return_to))
                .await
            {
                Ok(response) => Ok(response),
                Err(error) => match recovered.await {
                    Ok(request) if crate::h3_transport::allows_returned_request(&error) => {
                        Err(PooledSendError::Recovered { error, request })
                    }
                    _ => Err(PooledSendError::Failed(error)),
                },
            };
        }
        Self::try_send_on_pooled_connection(
            conn,
            request,
            url,
            crate::observer::NoopAttemptStartObserver,
        )
        .await
    }
}

fn validate_h2_connect_tunnel_response<B>(
    method: &http::Method,
    response: &http::Response<B>,
) -> Result<(), AioductError> {
    if *method == http::Method::CONNECT
        && response.status().is_success()
        && response.status() != http::StatusCode::OK
    {
        return Err(AioductError::Unsupported(
            "HTTP/2 CONNECT tunnel handoff requires status 200 because the HTTP/2 transport does not expose an upgrade stream for other successful statuses"
                .to_owned(),
        ));
    }
    Ok(())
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

fn prepare_h1_request_target<B>(request: &mut http::Request<B>) -> Result<(), AioductError> {
    if request.method() != http::Method::CONNECT && request.uri().scheme().is_some() {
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
        // Extended CONNECT retains :scheme and :path (RFC 8441 §4).
        if request.extensions().get::<hyper::ext::Protocol>().is_some() {
            if version == http::Version::HTTP_2 {
                crate::forward::validate_h2_authority_and_host(request.uri(), request.headers())?;
            }
            return Ok(());
        }
        // HTTP/2 and HTTP/3 CONNECT use authority-form.  Leaving the
        // user-facing absolute URI in place encodes forbidden :scheme/:path
        // pseudo-headers, which peers reject with PROTOCOL_ERROR (RFC 9113
        // §8.5). The origin URI remains available to the caller;
        // only the wire request target is normalized here.
        let authority = request
            .uri()
            .authority()
            .or_else(|| full_uri.authority())
            .ok_or_else(|| {
                AioductError::InvalidUrl("CONNECT request is missing authority".to_owned())
            })?;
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

fn h2_disconnect(error: &hyper::Error, closed: bool) -> bool {
    use std::error::Error as _;
    if error.is_user() {
        // Hyper's dropped dispatch callback is a user error with an opaque
        // cause. An upload error carries our typed Body::Error instead.
        return closed
            && error
                .source()
                .is_some_and(|cause| !cause.is::<AioductError>());
    }
    (closed && (error.is_closed() || error.is_canceled() || error.is_incomplete_message()))
        || error
            .source()
            .and_then(|cause| cause.downcast_ref::<std::io::Error>())
            .is_some_and(|cause| {
                matches!(
                    cause.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                )
            })
}

fn h2_disconnect_driver(
    error: &hyper::Error,
    closed: bool,
    group: Option<&crate::runtime::task_group::TaskGroup>,
) -> Option<std::sync::Arc<crate::runtime::task_group::H2DriverState>> {
    if h2_disconnect(error, closed) {
        group?.h2_driver()
    } else {
        None
    }
}

pub(super) fn observe_h2_closed(
    exit: crate::runtime::task_group::H2DriverGuard,
    metrics: &crate::pool::connection::ConnectionMetrics,
    error: Option<AioductError>,
) {
    exit.finish(
        error
            .as_ref()
            .and_then(remote_h2_error)
            .is_some_and(h2::Error::is_go_away),
    );
    metrics.observe_closed(error);
}

fn remote_h2_error(err: &AioductError) -> Option<&h2::Error> {
    let AioductError::Hyper(error) = err else {
        return None;
    };
    if error.is_user() {
        return None;
    }
    // Hyper exposes the h2 transport cause directly. An upload may carry an
    // unrelated h2 error of its own, which cannot authorize request replay.
    std::error::Error::source(error)?
        .downcast_ref::<h2::Error>()
        .filter(|cause| cause.is_remote())
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "tokio"))]
mod recovery_tests;
