use std::future::Future;

use crate::body::RequestBody;
use crate::client::{
    AttemptTimeouts, BodyReplayability, FinalizedRequestState, ReplayReason, RequestReplayPolicy,
};
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::response::Response;
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, RuntimeLocal};
use crate::timeout::Timeout;

use super::RequestBuilder;

impl<'a, R: RuntimeLocal, C: ConnectorLocal + Clone, O: crate::observer::Observer>
    RequestBuilder<'a, R, C, O, LocalMode>
{
    pub(crate) fn send_local_inner(
        self,
    ) -> impl Future<Output = Result<Response<crate::response::ResponseBody<LocalMode>>, AioductError>>
    {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        self.send_inner(None)
    }

    // Share the download part's attempt count and defer budget credit until
    // body completion, just like the Send path.
    pub(crate) async fn send_inner(
        mut self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response<crate::response::ResponseBody<crate::mode::LocalMode>>, AioductError> {
        let url = self.uri.clone();
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = self.client.try_clone_for_lifetime();
        let mut observation = if self.observation_disabled {
            None
        } else {
            crate::observer::LocalRequestObservationHandle::new(
                &*client.observer,
                crate::observer::RequestInfo {
                    method: &self.method,
                    initial_uri: &self.uri,
                },
                self.observation_context.take(),
            )
        };
        let max_download_bytes = self.max_download_bytes;
        let retry = self
            .retry
            .as_ref()
            .or(self.client.core.retry.as_ref())
            .cloned();
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let result = match retry {
            Some(config) => {
                Box::pin(self.send_with_retry(config, counter, attempt_observer, part_attempt))
                    .await
            }
            None => Box::pin(self.send_once(counter, attempt_observer)).await,
        };
        // Keep post-selection body processing outside retry, just like Send.
        // Eager cache reads must not create additional body retry opportunities.
        let result = match result {
            Ok(mut pending) => {
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                }
                if let Some(observation) = &observation {
                    pending.response = observation.count_original_data(pending.response);
                }
                let completion_timeout = pending.processing_timeout;
                let awaiting_handoff = pending.awaiting_handoff;
                let complete = async {
                    match pending.processing {
                        Some(processing) => {
                            client
                                .core
                                .finalize_response::<R, LocalMode>(
                                    pending.response,
                                    *processing,
                                    max_download_bytes,
                                )
                                .await
                        }
                        None => Ok((pending.response, false)),
                    }
                };
                let completed = match completion_timeout {
                    Some(duration) => {
                        Timeout::WithTimeout {
                            future: complete,
                            sleep: R::sleep(duration),
                        }
                        .await
                    }
                    None => complete.await,
                };
                match completed {
                    Ok((mut response, buffered)) => {
                        if let Some(observation) = &mut observation {
                            if buffered {
                                observation.finish_ended();
                            }
                            observation.attach_to_local_response(&mut response, awaiting_handoff);
                        }
                        Ok(response)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let (Err(error), Some(observation)) = (&result, &mut observation) {
            observation.finish_failed(error);
        }
        result.map_err(|error| error.with_url(url))
    }

    async fn send_once(
        self,
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::LocalAttemptObserver>,
    ) -> Result<crate::client::PendingResponse<LocalMode>, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.core.timeout)
        };
        let effective_connect_timeout = self.connect_timeout.or(self.client.core.connect_timeout);
        let effective_write_timeout = self.write_timeout.or(self.client.core.write_timeout);
        let effective_read_timeout = self.read_timeout.or(self.client.core.read_timeout);
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);

        let timeouts = AttemptTimeouts::new(effective_connect_timeout, effective_timeout);
        let execute_fut = self.client.execute_local(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            effective_write_timeout,
            effective_read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = match effective_timeout {
            Some(duration) => {
                Timeout::WithTimeout {
                    future: execute_fut,
                    sleep: R::sleep(duration),
                }
                .await
            }
            None => execute_fut.await,
        };
        if let (Err(error), Some(observer)) = (&result, &attempt_observer) {
            observer.failed(
                counter
                    .as_ref()
                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                error,
            );
        }
        result.map(|pending| pending.with_remaining_timeout(timeouts))
    }

    async fn send_with_retry(
        mut self,
        config: RetryConfig,
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::LocalAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<crate::client::PendingResponse<LocalMode>, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.core.timeout)
        };
        let effective_connect_timeout = self.connect_timeout.or(self.client.core.connect_timeout);
        let effective_write_timeout = self.write_timeout.or(self.client.core.write_timeout);
        let effective_read_timeout = self.read_timeout.or(self.client.core.read_timeout);
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);
        let initial_body_replayability = match self.body.as_ref() {
            Some(RequestBody::Buffered(_)) => BodyReplayability::Replayable,
            Some(RequestBody::Streaming(_)) => BodyReplayability::OneShot,
            None => BodyReplayability::Empty,
        };
        let mut body = self.body.take();
        let mut retry_after_delay = None;
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let finalized_request = std::sync::Mutex::new(
            FinalizedRequestState::new(
                self.method.clone(),
                initial_body_replayability,
                config.max_retries,
                config.budget.clone(),
            )
            .with_retry_attempt(first_attempt),
        );
        let mut attempt = first_attempt;

        loop {
            if attempt > first_attempt {
                let delay = retry_after_delay
                    .take()
                    .unwrap_or_else(|| config.delay_for_attempt(attempt - 1));
                let backoff = attempt_observer
                    .as_ref()
                    .and_then(|observer| observer.backoff(delay));
                R::sleep(delay).await;
                if let Some(backoff) = backoff {
                    backoff.complete();
                }
            }

            let body_for_attempt = match &mut body {
                Some(RequestBody::Buffered(bytes)) => Some(RequestBody::Buffered(bytes.clone())),
                Some(RequestBody::Streaming(_)) => body.take(),
                None => None,
            };
            let timeouts = AttemptTimeouts::new(effective_connect_timeout, effective_timeout);
            let execute_fut = self.client.execute_local(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body_for_attempt,
                self.version,
                timeouts,
                effective_write_timeout,
                effective_read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                automatic_content_digest,
                self.fragment.clone(),
                Some(&finalized_request),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );
            let result = match effective_timeout {
                Some(duration) => {
                    Timeout::WithTimeout {
                        future: execute_fut,
                        sleep: R::sleep(duration),
                    }
                    .await
                }
                None => execute_fut.await,
            };
            let (wire_method, replay_policy, has_replay_snapshot, current_attempt) = {
                let finalized_request = finalized_request
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                (
                    finalized_request.method().clone(),
                    RequestReplayPolicy::new(finalized_request.method(), finalized_request.body()),
                    finalized_request.has_replay_snapshot(),
                    finalized_request.retry_attempt(),
                )
            };
            attempt = current_attempt;
            if let Some(spent) = part_attempt.as_deref_mut() {
                *spent = attempt;
            }

            let result = result.map(|pending| pending.with_remaining_timeout(timeouts));
            match result {
                Ok(resp) => {
                    let default_should_retry = config.retry_on_status
                        && crate::retry::is_retryable_status(resp.status())
                        && crate::retry::is_idempotent(&wire_method);
                    let should_retry =
                        match config.classify_status(resp.status(), &wire_method, attempt) {
                            crate::retry::RetryDecision::Retry => true,
                            crate::retry::RetryDecision::DoNotRetry => false,
                            crate::retry::RetryDecision::UseDefault => default_should_retry,
                        };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .try_start_configured_retry()
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        retry_after_delay = crate::retry::parse_retry_after(resp.headers());
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.response_disposition(
                                attempt,
                                resp.info(),
                                crate::observer::ResponseDisposition::Retry,
                            );
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::ResponseStatus(resp.status()),
                            );
                        }
                        if let Some(cleanup) = attempt_observer.as_ref().and_then(|observer| {
                            observer.cleanup(
                                counter
                                    .as_ref()
                                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                            )
                        }) {
                            cleanup.finish(crate::observer::CleanupState::Stopped, None);
                        }
                        drop(resp);
                        attempt = next_attempt;
                        continue;
                    }
                    if finalized_request
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .retry_budget_denied()
                    {
                        return Ok(resp);
                    }
                    if part_attempt.is_none()
                        && let Some(ref budget) = config.budget
                    {
                        budget.deposit();
                    }
                    return Ok(resp);
                }
                Err(error) => {
                    let default_should_retry = crate::retry::is_retryable_error(&error)
                        && crate::retry::is_idempotent(&wire_method);
                    let should_retry = match config.classify_error(&error, &wire_method, attempt) {
                        crate::retry::RetryDecision::Retry => true,
                        crate::retry::RetryDecision::DoNotRetry => false,
                        crate::retry::RetryDecision::UseDefault => default_should_retry,
                    };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .try_start_configured_retry()
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.failed(attempt, &error);
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::Error { error: &error },
                            );
                        }
                        attempt = next_attempt;
                        continue;
                    }
                    if let Some(observer) = &attempt_observer {
                        observer.failed(
                            counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current),
                            &error,
                        );
                    }
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests {
    use std::time::Duration;

    use http::header::{HeaderMap, HeaderValue};
    use http::{Method, Version};

    use super::*;
    use crate::body::RequestBody;
    use crate::client::HttpEngineLocal;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    fn test_client() -> HttpEngineLocal<CompioRuntime, TcpConnector> {
        HttpEngineLocal::new()
    }

    #[test]
    fn header_sets_value() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        let req = rb.build().unwrap();
        assert_eq!(req.headers().get("accept").unwrap(), "text/html");
    }

    #[test]
    fn builder_read_accessors() {
        let client = test_client();
        let rb = client
            .post("http://example.com/path?q=1")
            .unwrap()
            .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));

        assert_eq!(rb.method_ref(), &http::Method::POST);
        assert_eq!(rb.url().to_string(), "http://example.com/path?q=1");
        assert_eq!(
            rb.headers_ref().get(http::header::ACCEPT).unwrap(),
            "text/html"
        );
    }

    #[test]
    fn headers_extends() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let mut hm = HeaderMap::new();
        hm.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        hm.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        );
        let rb = rb.headers(hm);
        let req = rb.build().unwrap();
        assert!(req.headers().contains_key("accept"));
        assert!(req.headers().contains_key("cache-control"));
    }

    #[test]
    fn header_str_valid() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.header_str("x-custom", "value").unwrap();
        let req = rb.build().unwrap();
        assert_eq!(req.headers().get("x-custom").unwrap(), "value");
    }

    #[test]
    fn header_str_invalid_name() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let result = rb.header_str("invalid header\n", "value");
        assert!(result.is_err());
    }

    #[test]
    fn header_str_invalid_value() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let result = rb.header_str("x-custom", "bad\0value");
        assert!(result.is_err());
    }

    #[test]
    fn bearer_auth_sets_authorization() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.bearer_auth("mytoken");
        let req = rb.build().unwrap();
        let auth = req
            .headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with("Bearer "));
        assert!(auth.contains("mytoken"));
    }

    #[test]
    fn basic_auth_with_password() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.basic_auth("user", Some("pass"));
        let req = rb.build().unwrap();
        let auth = req
            .headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with("Basic "));
    }

    #[test]
    fn basic_auth_without_password() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.basic_auth("user", None);
        let req = rb.build().unwrap();
        assert!(req.headers().contains_key("authorization"));
    }

    #[test]
    fn query_appends_params() {
        let client = test_client();
        let rb = client.get("http://example.com/path").unwrap();
        let rb = rb.query(&[("key", "value"), ("a", "b")]);
        let req = rb.build().unwrap();
        let uri = req.uri().to_string();
        assert!(uri.contains("key=value"));
        assert!(uri.contains("a=b"));
    }

    #[test]
    fn query_appends_to_existing() {
        let client = test_client();
        let rb = client.get("http://example.com/path?existing=1").unwrap();
        let rb = rb.query(&[("new", "2")]);
        let req = rb.build().unwrap();
        let uri = req.uri().to_string();
        assert!(uri.contains("existing=1"));
        assert!(uri.contains("new=2"));
    }

    #[test]
    fn query_encodes_special_chars() {
        let client = test_client();
        let rb = client.get("http://example.com/path").unwrap();
        let rb = rb.query(&[("key", "hello world"), ("tag", "a&b=c")]);
        let req = rb.build().unwrap();
        let uri = req.uri().to_string();
        assert!(uri.contains("hello%20world"));
        assert!(uri.contains("a%26b%3Dc"));
    }

    #[cfg(feature = "json")]
    #[test]
    fn query_serde_appends_params() {
        #[derive(serde::Serialize)]
        struct Params {
            key: String,
            num: i32,
        }
        let client = test_client();
        let rb = client.get("http://example.com/").unwrap();
        let rb = rb
            .query_serde(&Params {
                key: "val".into(),
                num: 42,
            })
            .unwrap();
        let req = rb.build().unwrap();
        let uri = req.uri().to_string();
        assert!(uri.contains("key=val"));
        assert!(uri.contains("num=42"));
    }

    #[cfg(feature = "json")]
    #[test]
    fn query_serde_empty_struct() {
        #[derive(serde::Serialize)]
        struct Empty {}
        let client = test_client();
        let rb = client.get("http://example.com/path").unwrap();
        let rb = rb.query_serde(&Empty {}).unwrap();
        let req = rb.build().unwrap();
        let uri = req.uri().to_string();
        assert!(!uri.contains('?'));
    }

    #[test]
    fn body_sets_buffered() {
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb.body("hello");
        let req = rb.build().unwrap();
        match req.into_body() {
            RequestBody::Buffered(b) => assert_eq!(b, "hello"),
            _ => panic!("expected buffered"),
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_sets_content_type_and_body() {
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb.json(&serde_json::json!({"key": "value"})).unwrap();
        let req = rb.build().unwrap();
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/json"
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_preserves_existing_content_type() {
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb
            .header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.api+json"),
            )
            .json(&serde_json::json!({"key": "value"}))
            .unwrap();
        let req = rb.build().unwrap();
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/vnd.api+json"
        );
    }

    #[test]
    fn form_sets_content_type_and_body() {
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb.form(&[("a", "1"), ("b", "2")]);
        let req = rb.build().unwrap();
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/x-www-form-urlencoded"
        );
        match req.into_body() {
            RequestBody::Buffered(b) => {
                let s = String::from_utf8(b.to_vec()).unwrap();
                assert!(s.contains("a=1"));
                assert!(s.contains("b=2"));
            }
            _ => panic!("expected buffered"),
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn form_serde_sets_body() {
        #[derive(serde::Serialize)]
        struct FormData {
            name: String,
        }
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb
            .form_serde(&FormData {
                name: "test".into(),
            })
            .unwrap();
        let req = rb.build().unwrap();
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/x-www-form-urlencoded"
        );
    }

    #[test]
    fn version_sets_http_version() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.version(Version::HTTP_11);
        let req = rb.build().unwrap();
        assert_eq!(req.version(), Version::HTTP_11);
    }

    #[test]
    fn build_default_body() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let req = rb.build().unwrap();
        assert_eq!(*req.method(), Method::GET);
    }

    #[test]
    fn try_clone_buffered() {
        let client = test_client();
        let rb = client.post("http://example.com").unwrap().body("data");
        let cloned = rb.try_clone();
        assert!(cloned.is_some());
    }

    #[test]
    fn try_clone_no_body() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let cloned = rb.try_clone();
        assert!(cloned.is_some());
    }

    #[test]
    fn try_clone_streaming_returns_none() {
        use http_body_util::BodyExt;
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let stream_body: crate::body::BoxBodySend = http_body_util::Empty::new()
            .map_err(|never| match never {})
            .boxed_unsync();
        let rb = rb.body_stream(stream_body);
        let cloned = rb.try_clone();
        assert!(cloned.is_none());
    }

    #[test]
    fn upgrade_sets_headers() {
        let client = test_client();
        let rb = client.get("http://example.com").unwrap();
        let rb = rb.upgrade();
        let req = rb.build().unwrap();
        assert_eq!(req.headers().get("connection").unwrap(), "Upgrade");
        assert_eq!(req.headers().get("upgrade").unwrap(), "websocket");
        assert_eq!(req.headers().get("sec-websocket-version").unwrap(), "13");
        assert!(req.headers().get("sec-websocket-key").is_some());
        assert_eq!(req.version(), Version::HTTP_11);
    }

    #[test]
    fn multipart_sets_content_type() {
        let mp = crate::multipart::Multipart::new().text("field", "value");
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let rb = rb.multipart(mp);
        let req = rb.build().unwrap();
        let ct = req.headers().get("content-type").unwrap().to_str().unwrap();
        assert!(ct.starts_with("multipart/form-data; boundary="));
    }

    #[test]
    fn timeout_setter() {
        let client = test_client();
        let rb = client
            .get("http://example.com")
            .unwrap()
            .timeout(Duration::from_secs(5));
        let _req = rb.build().unwrap();
    }

    #[test]
    fn connect_timeout_setter() {
        let client = test_client();
        let rb = client
            .get("http://example.com")
            .unwrap()
            .connect_timeout(Duration::from_secs(2));
        assert_eq!(rb.connect_timeout, Some(Duration::from_secs(2)));
    }

    #[test]
    fn debug_request_builder_local() {
        let client = test_client();
        let rb = client.get("http://example.com/path").unwrap();
        let dbg = format!("{rb:?}");
        assert!(
            dbg.contains("RequestBuilder"),
            "Debug output should contain struct name, got: {dbg}"
        );
        assert!(
            dbg.contains("GET"),
            "Debug output should contain method, got: {dbg}"
        );
    }

    #[test]
    fn force_addr_setter_local() {
        let client = test_client();
        let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let rb = client.get("http://example.com").unwrap().force_addr(addr);
        assert_eq!(rb.force_addr, Some(addr));
    }

    #[test]
    fn retry_setter_and_try_clone_local() {
        let client = test_client();
        let rb = client
            .get("http://example.com")
            .unwrap()
            .retry(RetryConfig::default().max_retries(5))
            .max_download_bytes(4096);
        assert_eq!(rb.retry.as_ref().unwrap().max_retries, 5);
        assert_eq!(rb.max_download_bytes, Some(4096));
        let cloned = rb.try_clone().unwrap();
        assert_eq!(cloned.retry.as_ref().unwrap().max_retries, 5);
        assert_eq!(cloned.max_download_bytes, Some(4096));
    }
}
