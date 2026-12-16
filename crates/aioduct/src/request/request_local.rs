use std::future::Future;
use std::ops::ControlFlow;

use crate::client::{AttemptTimeouts, PendingResponse};
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::observer::{
    LocalAttemptObserver, LocalRequestObservationHandle, Observer, RequestAttemptCounter,
    RequestInfo,
};
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::RequestBuilder;
use super::retry_machine::{
    RetryAttempt, RetryMachine, finalize_pending_response, handle_retry_outcome, sleep_backoff,
    with_optional_timeout,
};

impl<'a, R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>
    RequestBuilder<'a, R, C, O, LocalMode>
{
    pub(crate) fn send_local_inner(
        self,
    ) -> impl Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        self.send_inner(None)
    }

    // Share the download part's attempt count and defer budget credit until
    // body completion, just like the Send path.
    pub(crate) async fn send_inner(
        mut self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        let url = self.uri.clone();
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = self.client.try_clone_for_lifetime();
        let mut observation = if self.observation_disabled {
            None
        } else {
            LocalRequestObservationHandle::new(
                &*client.observer,
                RequestInfo {
                    method: &self.method,
                    initial_uri: &self.uri,
                },
                self.observation_context.take(),
            )
        };
        let max_download_bytes = self.max_download_bytes;
        let effective_retry = self.effective_retry();
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let result = match effective_retry {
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
                    pending.response = observation.count_original_data(pending.response);
                }
                let awaiting_handoff = pending.awaiting_handoff;
                let completed = match pending.processing {
                    Some(processing) => {
                        Box::pin(finalize_pending_response::<R, LocalMode>(
                            &client.core,
                            pending.response,
                            *processing,
                            pending.processing_deadline,
                            pending.processing_timeout,
                            max_download_bytes,
                        ))
                        .await
                    }
                    None => Ok((pending.response, false)),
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
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let options = self.effective_options();
        let timeouts = AttemptTimeouts::for_runtime::<R>(options.connect_timeout, options.timeout);
        let execute_fut = self.client.execute_local(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            options.write_timeout,
            options.read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            options.automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = with_optional_timeout::<R, _>(
            execute_fut,
            timeouts.request_deadline().end,
            options.timeout,
        )
        .await;
        if let (Err(error), Some(observer)) = (&result, &attempt_observer) {
            observer.failed(
                counter.as_ref().map_or(0, RequestAttemptCounter::current),
                error,
            );
        }
        result.map(|pending| pending.with_remaining_timeout(timeouts))
    }

    async fn send_with_retry(
        self,
        config: RetryConfig,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<LocalAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut machine = RetryMachine::<LocalMode>::for_runtime::<R>(
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R, _>(machine.next_backoff(), attempt_observer.as_ref()).await?;
            let RetryAttempt {
                body,
                attempt_timeout,
                active,
            } = machine.begin_attempt()?;

            let execute_fut = self.client.execute_local(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body,
                self.version,
                active.timeouts(),
                options.write_timeout,
                options.read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                options.automatic_content_digest,
                self.fragment.clone(),
                Some(machine.finalized_request()),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );
            let result = with_optional_timeout::<R, _>(
                execute_fut,
                active.timeouts().request_deadline().end,
                attempt_timeout,
            )
            .await;
            let outcome = machine.on_attempt_result(active, result, part_attempt.as_deref_mut());
            if let ControlFlow::Break(final_result) =
                handle_retry_outcome(outcome, counter.as_ref(), attempt_observer.as_ref())
            {
                return final_result;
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
        let client = test_client();
        let rb = client.post("http://example.com").unwrap();
        let stream_body = crate::body::StreamingBody::empty();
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
