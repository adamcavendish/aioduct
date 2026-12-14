use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderMap};
use http::{Method, StatusCode, Uri};
use http_body_util::BodyExt;

use super::replay::{FinalizedCacheState, FinalizedRequestSnapshot, RetryEligibilityPermit};
use super::request_flow::{CacheLookupOutcome, PostExecuteAction};
use super::{AttemptTimeouts, BodyReplayability, FinalizedRequestState, HttpEngineSend};
use super::{PendingResponse, ResponseProcessing};
use crate::body::{RequestBody, RequestBodySend};
use crate::digest_fields::ContentDigestBody;
use crate::error::AioductError;
use crate::response::Response;
use crate::runtime::{ConnectorSend, RuntimePoll};

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineSend<R, C, O>
where
    O: crate::observer::Observer + Send + Sync + 'static,
    O::ConnectionObservation: Send + Sync,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_send(
        &self,
        method: Method,
        original_uri: Uri,
        headers: http::HeaderMap,
        body: Option<RequestBody>,
        version: Option<http::Version>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        read_timeout: Option<Duration>,
        no_decompression: bool,
        bypass_cache: bool,
        mut force_addr: Option<SocketAddr>,
        protocol_hint: crate::pool::ProtocolHint,
        automatic_content_digest: bool,
        mut original_fragment: Option<String>,
        finalized_request: Option<&std::sync::Mutex<FinalizedRequestState>>,
        counter: Option<&crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<&crate::observer::SendAttemptObserver>,
    ) -> Result<PendingResponse, AioductError> {
        let ((mut replay_snapshot, retry_token), rejected_alias) = finalized_request
            .map(|state| {
                let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
                (
                    state.take_send_replay(),
                    state
                        .rejected_alias
                        .as_ref()
                        .map(|(_, alias)| alias.clone()),
                )
            })
            .unwrap_or_default();
        let recovery_deadline = if rejected_alias.is_some() && replay_snapshot.is_some() {
            timeouts.request_deadline()
        } else {
            super::DispatchDeadline::default()
        };
        recovery_deadline.check()?;
        if let (Some(snapshot), Some(digest)) =
            (replay_snapshot.as_mut(), self.core.digest_auth.as_ref())
        {
            snapshot.refresh_digest_authorization(digest);
        }
        if let Some(snapshot) = replay_snapshot.as_ref() {
            force_addr = snapshot.force_addr;
            original_fragment = snapshot.fragment().map(str::to_owned);
        }
        let first_uri = replay_snapshot
            .as_ref()
            .map(FinalizedRequestSnapshot::effective_uri)
            .unwrap_or(&original_uri);
        if self.core.https_only && first_uri.scheme() != Some(&http::uri::Scheme::HTTPS) {
            return Err(AioductError::HttpsOnly(
                first_uri.scheme_str().unwrap_or("none").to_owned(),
            ));
        }

        let site_for_cookies: String = original_uri
            .authority()
            .map(|a| a.host().to_owned())
            .unwrap_or_default();

        let mut current_uri = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.effective_uri().clone())
            .unwrap_or_else(|| self.core.maybe_upgrade_hsts(original_uri));
        let mut current_method = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.method().clone())
            .unwrap_or(method);
        let mut current_body = body;
        let mut current_headers = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.headers().clone())
            .unwrap_or(headers);

        if replay_snapshot.is_none() {
            self.core
                .apply_default_headers_with(&mut current_headers, no_decompression);
        }

        // Transport recovery owns its own request. Only configured retries and
        // Digest authentication consume a finalized snapshot above dispatch.
        let needs_replay_snapshot = finalized_request.is_some() || self.core.digest_auth.is_some();
        for _ in 0..=self.core.redirect_policy.max_redirects() {
            let (
                mut request,
                body_for_replay,
                body_replayability,
                mut cache_entry,
                stale_if_error,
                mut cache_request_headers,
                finalized_cache_state,
            ) = if let Some(snapshot) = replay_snapshot.as_ref() {
                current_uri = snapshot.effective_uri().clone();
                current_headers = snapshot.headers().clone();
                let applied_cookie_header = self.core.refresh_replay_headers(
                    &current_uri,
                    Some(&site_for_cookies),
                    snapshot.applied_cookie_header(),
                    &mut current_headers,
                );

                let replay_body = snapshot.body_bytes();
                let req_body: RequestBodySend = http_body_util::Full::new(replay_body)
                    .map_err(|never| match never {})
                    .boxed_unsync();
                let req_body = match write_timeout {
                    Some(duration) => {
                        crate::timeout::WriteTimeoutBody::<_, R>::new(req_body, duration)
                            .map_err(|error| error)
                            .boxed_unsync()
                    }
                    None => req_body,
                };
                let finalized_cache_state = snapshot.cache_state();
                let cache_entry = finalized_cache_state.cache_entry();
                let stale_if_error = finalized_cache_state.stale_if_error();
                let mut cache_request_headers = finalized_cache_state.request_headers().clone();
                match current_headers.get(http::header::COOKIE).cloned() {
                    Some(cookie) => {
                        cache_request_headers.insert(http::header::COOKIE, cookie);
                    }
                    None => {
                        cache_request_headers.remove(http::header::COOKIE);
                    }
                }
                let mut request = snapshot.to_request(req_body);
                *request.headers_mut() = current_headers.clone();
                if let Some(applied_cookie_header) = applied_cookie_header {
                    request
                        .extensions_mut()
                        .insert(super::replay::AppliedCookieHeader(applied_cookie_header));
                }
                let body_for_replay = snapshot.stale_replay_bytes().map(RequestBody::Buffered);

                (
                    request,
                    body_for_replay,
                    snapshot.body_replayability(),
                    cache_entry,
                    stale_if_error,
                    cache_request_headers,
                    None,
                )
            } else {
                if let Some(finalized_request) = finalized_request {
                    finalized_request
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .clear_replay_snapshot();
                }
                let applied_cookie_header = self.core.prepare_request_headers_tracking(
                    &current_uri,
                    Some(&site_for_cookies),
                    &mut current_headers,
                );

                let (req_body, body_for_replay, digest_body, body_replayability) =
                    match current_body.take() {
                        Some(RequestBody::Buffered(body)) => {
                            let body_clone = RequestBody::Buffered(body.clone());
                            let digest_body = ContentDigestBody::Buffered(body.clone());
                            (
                                RequestBody::Buffered(body).into_hyper_body(),
                                Some(body_clone),
                                digest_body,
                                BodyReplayability::Replayable,
                            )
                        }
                        Some(body @ RequestBody::Streaming(_)) => (
                            body.into_hyper_body(),
                            None,
                            ContentDigestBody::Unavailable,
                            BodyReplayability::OneShot,
                        ),
                        None => {
                            let empty: RequestBodySend = http_body_util::Full::new(Bytes::new())
                                .map_err(|never| match never {})
                                .boxed_unsync();
                            (
                                empty,
                                None,
                                ContentDigestBody::None,
                                BodyReplayability::Empty,
                            )
                        }
                    };

                let req_body = match write_timeout {
                    Some(duration) => {
                        crate::timeout::WriteTimeoutBody::<_, R>::new(req_body, duration)
                            .map_err(|error| error)
                            .boxed_unsync()
                    }
                    None => req_body,
                };
                let req_uri: Uri = match current_uri.path_and_query() {
                    Some(path_and_query) => Uri::from(path_and_query.clone()),
                    None => Uri::from_static("/"),
                };
                let mut builder = http::Request::builder()
                    .method(current_method.clone())
                    .uri(req_uri);
                if let Some(version) = version {
                    builder = builder.version(version);
                }

                let mut request = builder.body(req_body)?;
                *request.headers_mut() = current_headers.clone();
                if let Some(applied_cookie_header) = applied_cookie_header {
                    request
                        .extensions_mut()
                        .insert(super::replay::AppliedCookieHeader(applied_cookie_header));
                }
                current_method = request.method().clone();
                if let Some(finalized_request) = finalized_request {
                    finalized_request
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .record_finalized(current_method.clone(), body_replayability, None);
                }

                request
                    .headers_mut()
                    .remove(http::header::TRANSFER_ENCODING);
                request.headers_mut().remove(http::header::CONTENT_LENGTH);
                self.core.apply_automatic_content_digest(
                    automatic_content_digest,
                    request.headers_mut(),
                    &digest_body,
                )?;

                let (cache_state, stale_if_error) = if bypass_cache {
                    (CacheLookupOutcome::Miss, None)
                } else {
                    self.core
                        .cache_lookup(&current_method, &current_uri, request.headers_mut())
                };
                let cache_entry = match cache_state {
                    CacheLookupOutcome::Fresh(response) => {
                        let mut response = *response;
                        response.set_fragment(original_fragment.clone());
                        return Ok(PendingResponse::ready(
                            response,
                            crate::observer::ResponseSource::CacheHit,
                        ));
                    }
                    CacheLookupOutcome::Stale(entry) => Some(entry),
                    CacheLookupOutcome::Miss => None,
                };
                sync_cache_validators(request.headers(), &mut current_headers);
                let cache_request_headers = request.headers().clone();
                let finalized_cache_state =
                    (needs_replay_snapshot && body_replayability.can_reproduce()).then(|| {
                        FinalizedCacheState::new(
                            cache_entry.clone(),
                            stale_if_error,
                            cache_request_headers.clone(),
                        )
                    });

                (
                    request,
                    body_for_replay,
                    body_replayability,
                    cache_entry,
                    stale_if_error,
                    cache_request_headers,
                    finalized_cache_state,
                )
            };

            if let Some(signature) = self
                .core
                .prepare_final_request_signature(&current_uri, &mut request)?
            {
                let signature_headers = recovery_deadline
                    .before_dispatch(signature.sign_send())
                    .await??;
                signature_headers.insert_into(request.headers_mut())?;
            }

            if let Some(alias) = &rejected_alias {
                request.extensions_mut().insert(alias.clone());
            }
            if let Some(counter) = counter {
                request.extensions_mut().insert(counter.clone());
            }
            if let Some(observer) = attempt_observer {
                request.extensions_mut().insert(observer.clone());
            }
            current_method = request.method().clone();
            let replay_bytes_for_stale = match body_for_replay.as_ref() {
                Some(RequestBody::Buffered(b)) => Some(b.clone()),
                _ => None,
            };
            let finalized_snapshot = if let Some(mut snapshot) = replay_snapshot.take() {
                // Only a replay of this exact hop inherits its Digest challenge.
                snapshot.update_replay_head(&request);
                Some(snapshot)
            } else {
                finalized_cache_state.and_then(|cache_state| {
                    FinalizedRequestSnapshot::capture(
                        &request,
                        &current_uri,
                        force_addr,
                        replay_bytes_for_stale.clone(),
                        body_replayability,
                        cache_state,
                        original_fragment.clone(),
                    )
                })
            };
            if let Some(finalized_request) = finalized_request {
                finalized_request
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .record_finalized(
                        current_method.clone(),
                        body_replayability,
                        finalized_snapshot.clone(),
                    );
            }

            if let Some(token) = &retry_token {
                request.extensions_mut().insert(token.dispatch.clone());
            }
            let selected_protocol_hint = super::auto_tune::select_protocol(
                self.core.auto_tune.as_ref(),
                version,
                protocol_hint,
                &request,
            );

            let resp = match self
                .execute_single_with_hint_send(
                    request,
                    &current_uri,
                    selected_protocol_hint,
                    replay_bytes_for_stale,
                    timeouts,
                    write_timeout,
                    None,
                    force_addr,
                    true,
                    body_replayability,
                    attempt_observer,
                )
                .await
            {
                Ok(resp) => {
                    // A redirect, retry, or cached representation may consume this response.
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if self.core.h3_endpoint.is_some() {
                        self.core.cache_alt_svc(
                            &current_uri,
                            resp.headers(),
                            crate::alt_svc::RequestTime::delay(&resp),
                        );
                    }
                    let attempt = counter.map(crate::observer::RequestAttemptCounter::current);
                    if resp.status().is_server_error()
                        && let Some(sie_duration) = stale_if_error
                        && let Some(ref cached) = cache_entry
                        && cached.age <= sie_duration
                    {
                        if let Some(observer) = attempt_observer {
                            observer.response_disposition(
                                attempt.unwrap_or(0),
                                crate::observer::ResponseInfo {
                                    status: resp.status(),
                                    version: Some(resp.version()),
                                    source: crate::observer::ResponseSource::Transport,
                                },
                                crate::observer::ResponseDisposition::StaleIfError,
                            );
                        }
                        let cleanup = attempt_observer.and_then(|observer| {
                            observer.cleanup(
                                counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                            )
                        });
                        let result = resp.discard_body().await;
                        if let Some(cleanup) = cleanup {
                            cleanup.drained(&result);
                        }
                        // SAFETY: cache_entry is guaranteed Some by the let-chain
                        // guard above. Use take() to move ownership out.
                        if let Some(cached) = cache_entry.take() {
                            let http_resp = cached.into_http_response();
                            let mut response = Response::from_boxed(http_resp, current_uri);
                            response.set_fragment(original_fragment.clone());
                            return Ok(PendingResponse::ready(
                                response,
                                crate::observer::ResponseSource::CacheStaleIfError,
                            ));
                        }
                        // Unreachable: if the guard matched, cache_entry was Some.
                        return Err(AioductError::Other(
                            "stale cache entry unexpectedly missing".into(),
                        ));
                    }
                    resp
                }
                Err(e) => {
                    if let Some(observer) = attempt_observer {
                        observer.failed(
                            counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                            &e,
                        );
                    }
                    // A waiter can report the overall deadline before the outer timer polls.
                    if timeouts.request_timed_out(&e) {
                        return Err(e);
                    }
                    if let Some(sie_duration) = stale_if_error
                        && self.core.allows_stale_on_error(&current_uri, &e)
                        && let Some(cached) = cache_entry
                        && cached.age <= sie_duration
                    {
                        let http_resp = cached.into_http_response();
                        let mut response = Response::from_boxed(http_resp, current_uri);
                        response.set_fragment(original_fragment.clone());
                        return Ok(PendingResponse::ready(
                            response,
                            crate::observer::ResponseSource::CacheStaleIfError,
                        ));
                    }
                    return Err(e);
                }
            };

            let resp = self
                .maybe_retry_digest(
                    resp,
                    &mut current_headers,
                    finalized_snapshot.as_ref(),
                    timeouts,
                    write_timeout,
                    selected_protocol_hint,
                    finalized_request,
                    counter,
                    attempt_observer,
                )
                .await?;
            if let Some(value) = current_headers.get(AUTHORIZATION).cloned() {
                cache_request_headers.insert(AUTHORIZATION, value);
            }

            match self.core.post_execute(
                &resp,
                &current_method,
                &current_uri,
                &mut current_headers,
                body_for_replay,
                original_fragment.as_deref(),
            )? {
                PostExecuteAction::Done => {
                    if resp.status() == StatusCode::NOT_MODIFIED
                        && let Some(cached) = cache_entry
                    {
                        if let Some(observer) = attempt_observer {
                            observer.response_disposition(
                                counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                                crate::observer::ResponseInfo {
                                    status: resp.status(),
                                    version: Some(resp.version()),
                                    source: crate::observer::ResponseSource::Transport,
                                },
                                crate::observer::ResponseDisposition::CacheRevalidation,
                            );
                        }
                        if let Some(cleanup) = attempt_observer.and_then(|observer| {
                            observer.cleanup(
                                counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                            )
                        }) {
                            cleanup.finish(crate::observer::CleanupState::Stopped, None);
                        }
                        drop(resp);
                        let http_resp = cached.into_http_response();
                        let mut final_resp = Response::from_boxed(http_resp, current_uri);
                        final_resp.set_fragment(original_fragment);
                        return Ok(PendingResponse::ready(
                            final_resp,
                            crate::observer::ResponseSource::CacheRevalidated,
                        ));
                    }
                    let mut final_resp = resp;
                    final_resp.set_fragment(original_fragment);
                    let awaiting_handoff = final_resp.status() == StatusCode::SWITCHING_PROTOCOLS
                        || (current_method == Method::CONNECT && final_resp.status().is_success());
                    return Ok(PendingResponse {
                        response: final_resp,
                        source: crate::observer::ResponseSource::Transport,
                        processing_timeout: None,
                        awaiting_handoff,
                        processing: Some(ResponseProcessing {
                            method: current_method,
                            uri: current_uri,
                            request_headers: cache_request_headers,
                            read_timeout,
                            no_decompression,
                            bypass_cache,
                        }),
                    });
                }
                PostExecuteAction::Redirect {
                    uri,
                    method,
                    body,
                    fragment,
                } => {
                    if let Some(observer) = attempt_observer {
                        observer.response_disposition(
                            counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                            crate::observer::ResponseInfo {
                                status: resp.status(),
                                version: Some(resp.version()),
                                source: crate::observer::ResponseSource::Transport,
                            },
                            crate::observer::ResponseDisposition::Redirect,
                        );
                    }
                    let cleanup = attempt_observer.and_then(|observer| {
                        observer.cleanup(
                            counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                        )
                    });
                    let result = resp.discard_body().await;
                    if let Some(cleanup) = cleanup {
                        cleanup.drained(&result);
                    }
                    force_addr = self
                        .core
                        .redirected_force_addr(&current_uri, &uri, force_addr);
                    current_uri = uri;
                    current_method = method;
                    current_body = body;
                    // Update effective fragment for next redirect hop.
                    // Location fragment takes priority; original fragment inherited
                    // when Location has none (handled in resolve_redirect).
                    original_fragment = fragment;
                }
            }
        }

        Err(AioductError::TooManyRedirects(
            self.core.redirect_policy.max_redirects(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn maybe_retry_digest(
        &self,
        resp: Response,
        headers: &mut HeaderMap,
        snapshot: Option<&FinalizedRequestSnapshot>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        protocol_hint: crate::pool::ProtocolHint,
        finalized_request: Option<&std::sync::Mutex<FinalizedRequestState>>,
        counter: Option<&crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<&crate::observer::SendAttemptObserver>,
    ) -> Result<Response, AioductError> {
        let Some(ref digest) = self.core.digest_auth else {
            return Ok(resp);
        };
        if !digest.needs_retry(resp.status(), resp.headers()) {
            return Ok(resp);
        }
        let Some(snapshot) = snapshot else {
            return Ok(resp);
        };

        let digest_response = crate::observer::ResponseInfo {
            status: resp.status(),
            version: Some(resp.version()),
            source: crate::observer::ResponseSource::Transport,
        };

        let challenge_headers = resp.headers().clone();
        let Some(challenge) = digest.prepare(&challenge_headers) else {
            return Ok(resp);
        };
        if !digest.can_authorize_prepared(snapshot.method(), snapshot.request_uri(), &challenge) {
            return Ok(resp);
        }
        let retry_eligibility = if let Some(finalized_request) = finalized_request {
            let Some(permit) = RetryEligibilityPermit::try_new(finalized_request) else {
                return Ok(resp);
            };
            Some(permit)
        } else {
            None
        };

        let deadline = timeouts.request_deadline();
        deadline.check()?;
        if let Some(observer) = attempt_observer {
            observer.response_disposition(
                counter.map_or(0, crate::observer::RequestAttemptCounter::current),
                digest_response,
                crate::observer::ResponseDisposition::AuthenticationReplay,
            );
        }

        let cleanup = attempt_observer.and_then(|observer| {
            observer.cleanup(counter.map_or(0, crate::observer::RequestAttemptCounter::current))
        });
        let drained = deadline
            .before_dispatch(resp.discard_body())
            .await
            .and_then(|body| body);
        if let Some(cleanup) = cleanup {
            cleanup.drained(&drained);
        }
        drained?;
        deadline.check()?;
        let auth_value = digest
            .authorize_prepared(snapshot.method(), snapshot.request_uri(), &challenge)
            .ok_or_else(|| {
                AioductError::Other("digest authorization failed after replay quiescence".into())
            })?;

        let authenticated = snapshot.with_digest_authorization(auth_value, challenge);
        let replay_for_stale = authenticated.stale_replay_bytes();
        let retry_body: RequestBodySend = http_body_util::Full::new(authenticated.body_bytes())
            .map_err(|never| match never {})
            .boxed_unsync();
        let retry_body = match write_timeout {
            Some(duration) => crate::timeout::WriteTimeoutBody::<_, R>::new(retry_body, duration)
                .map_err(|error| error)
                .boxed_unsync(),
            None => retry_body,
        };
        let mut retry_request = authenticated.to_request(retry_body);
        if let Some(observer) = attempt_observer {
            retry_request.extensions_mut().insert(observer.clone());
        }
        *headers = authenticated.headers().clone();
        deadline.check()?;
        if let Some(signature) = self
            .core
            .prepare_final_request_signature(authenticated.effective_uri(), &mut retry_request)?
        {
            let signature_headers = deadline.before_dispatch(signature.sign_send()).await??;
            signature_headers.insert_into(retry_request.headers_mut())?;
        }
        deadline.check()?;
        let authenticated = authenticated.with_request_head_from(&retry_request);
        if let Some(finalized_request) = finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .record_finalized(
                    authenticated.method().clone(),
                    authenticated.body_replayability(),
                    Some(authenticated.clone()),
                );
        }

        let effective_uri = authenticated.effective_uri().clone();
        let body_replayability = authenticated.body_replayability();
        if let Some(permit) = retry_eligibility {
            permit.commit();
        }

        let resp = self
            .execute_single_with_hint_send(
                retry_request,
                &effective_uri,
                protocol_hint,
                replay_for_stale,
                timeouts,
                write_timeout,
                None,
                authenticated.force_addr,
                true,
                body_replayability,
                attempt_observer,
            )
            .await?;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.core.h3_endpoint.is_some() {
            self.core.cache_alt_svc(
                &effective_uri,
                resp.headers(),
                crate::alt_svc::RequestTime::delay(&resp),
            );
        }
        Ok(resp)
    }

    pub(crate) async fn finalize_response_send(
        &self,
        resp: Response,
        processing: ResponseProcessing,
        max_download_bytes: Option<u64>,
    ) -> Result<(Response, bool), AioductError> {
        let ResponseProcessing {
            method,
            uri,
            request_headers,
            read_timeout,
            no_decompression,
            bypass_cache,
        } = processing;
        // RFC 9110 §9.3.2: HEAD responses carry representation metadata without a body;
        // do not strip Content-Encoding or Content-Length by running decompression.
        let resp =
            if !no_decompression && !self.core.accept_encoding.is_empty() && method != Method::HEAD
            {
                resp.decompress(&self.core.accept_encoding, max_download_bytes)?
            } else {
                resp
            };

        let resp = if let Some(read_timeout) = read_timeout {
            resp.apply_read_timeout::<R>(read_timeout)
        } else {
            resp
        };

        let resp = if let Some(ref limiter) = self.core.bandwidth_limiter {
            resp.apply_bandwidth_limit::<R>(limiter.clone())
        } else {
            resp
        };

        if !bypass_cache && let Some(ref cache) = self.core.cache {
            let status = resp.status();
            let headers = resp.headers().clone();
            if crate::cache::is_response_cacheable(status, &headers) {
                let fragment = resp.fragment().map(str::to_owned);
                let body_bytes = resp.bytes().await?;
                cache.store(
                    &method,
                    &uri,
                    status,
                    &headers,
                    &body_bytes,
                    &request_headers,
                );
                let cached_resp = super::boxed_response_from_bytes(status, &headers, body_bytes);
                let mut response = Response::from_boxed(cached_resp, uri);
                response.set_fragment(fragment);
                return Ok((response, true));
            }
        }

        Ok((resp, false))
    }
}

fn sync_cache_validators(source: &HeaderMap, target: &mut HeaderMap) {
    for name in [http::header::IF_NONE_MATCH, http::header::IF_MODIFIED_SINCE] {
        if let Some(value) = source.get(&name).cloned() {
            target.insert(name, value);
        }
    }
}
