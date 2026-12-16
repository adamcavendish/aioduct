use std::sync::Arc;

use bytes::Bytes;
use http_body::Body;

use crate::client::AttemptTimeouts;
use crate::error::AioductError;
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureConfig, MessageSignatureLocalAsyncSigner,
};
use crate::mode::LocalMode;
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::{
    ForwardBuilder, ForwardH3Policy, PreparedForwardRequest, is_forward_awaiting_handoff,
    sign_final_forward_request,
};

impl<'a, R, C, B, O> ForwardBuilder<'a, R, C, B, O, LocalMode>
where
    O: crate::observer::Observer,
{
    /// Mutate the request parts just before sending to the upstream.
    ///
    /// This is the escape hatch for any transformation not covered by other
    /// builder methods.
    pub fn on_request(mut self, f: impl FnOnce(&mut http::request::Parts) + 'static) -> Self {
        self.on_request = Some(Box::new(f));
        self
    }

    /// Mutate the response before returning to the caller.
    ///
    /// Use `resp.headers_mut()`, `resp.extensions_mut()`, etc.
    pub fn on_response(
        mut self,
        f: impl FnOnce(&mut Response<ResponseBody<LocalMode>>) + 'static,
    ) -> Self {
        self.on_response = Some(Box::new(f));
        self
    }

    /// Sign the downstream response with an async signer on [`LocalMode`] runtimes.
    ///
    /// The returned signing future does not need to be [`Send`].
    pub fn response_message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureLocalAsyncSigner,
    ) -> Self {
        self.response_message_signature = Some(AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(signer),
        ));
        self
    }
}

impl<'a, R: RuntimeLocal, C: ConnectorLocal + Clone, B, O> ForwardBuilder<'a, R, C, B, O, LocalMode>
where
    O: crate::observer::Observer,
    B: Body<Data = Bytes> + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Execute the forwarded request.
    pub async fn send(self) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        let PreparedForwardRequest {
            client,
            mut request,
            full_uri,
            protocol_hint,
            body_replayability,
            finalizer,
            timeout,
            connect_timeout,
            first_byte_timeout,
            write_timeout,
            sign_final_request,
            observation_disabled,
            observation_context,
        } = self.prepare_request(ForwardH3Policy::Disabled, |body| Box::pin(body))?;

        let read_timeout = finalizer.read_timeout;
        let first_byte = first_byte_timeout.map(crate::timeout::FirstByte::for_runtime::<R>);
        let request_method = finalizer.request_method.clone();
        let mut observation = if observation_disabled {
            None
        } else {
            crate::observer::LocalRequestObservationHandle::new(
                &*client.observer,
                crate::observer::RequestInfo {
                    method: &request_method,
                    initial_uri: &full_uri,
                },
                observation_context,
            )
        };
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        if let Some(counter) = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter())
        {
            request.extensions_mut().insert(counter);
        }
        let response_observer = observation
            .as_ref()
            .map(|observation| observation.response_observer());
        let timeouts = AttemptTimeouts::for_runtime::<R>(connect_timeout, timeout);
        let send_fut = Box::pin(async move {
            sign_final_forward_request::<LocalMode>(
                &client.core,
                &full_uri,
                &mut request,
                sign_final_request,
            )
            .await?;
            let mut dispatch = std::pin::pin!(client.execute_single_local(
                request,
                &full_uri,
                None,
                timeouts,
                write_timeout,
                first_byte.as_ref(),
                None,
                protocol_hint,
                sign_final_request,
                body_replayability,
                attempt_observer.clone(),
            ));
            let execution = match &first_byte {
                Some(clock) => {
                    crate::timeout::race_deadline(dispatch.as_mut(), clock.expired::<R>())
                        .await
                        .unwrap_or(Err(AioductError::ReadTimeout))
                }
                None => dispatch.await,
            };
            if let (Err(error), Some(observer)) = (&execution, &attempt_observer) {
                observer.failed(observer.current_attempt(), error);
            }
            let resp = execution?;

            if let Some(observer) = response_observer.as_ref() {
                observer.observe_headers(crate::observer::ResponseInfo {
                    status: resp.status(),
                    version: Some(resp.version()),
                    source: crate::observer::ResponseSource::Transport,
                });
            }

            finalizer.finalize::<R>(resp).await
        });

        let result = if let Some(duration) = timeout {
            crate::timeout::Timeout::WithTimeout {
                future: send_fut,
                sleep: crate::runtime::time::DeadlineSleep::<R>::new(
                    timeouts.request_deadline().end,
                    duration,
                ),
            }
            .await
        } else {
            send_fut.await
        };
        let resp = match result {
            Ok(response) => response,
            Err(error) => {
                if let Some(observation) = &mut observation {
                    observation.finish_failed(&error);
                }
                return Err(error);
            }
        };
        let mut resp = if let Some(duration) = read_timeout {
            resp.apply_read_timeout::<R>(duration)
        } else {
            resp
        };
        if let Some(observation) = &mut observation {
            let awaiting_handoff = is_forward_awaiting_handoff(&request_method, resp.status());
            observation.attach_to_local_response(&mut resp, awaiting_handoff);
        }
        Ok(resp)
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests {
    use std::time::Duration;

    use http::header::HeaderValue;

    use super::*;
    use crate::client::HttpEngineLocal;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    fn test_client() -> HttpEngineLocal<CompioRuntime, TcpConnector> {
        HttpEngineLocal::new()
    }

    fn dummy_request(path: &str) -> http::Request<http_body_util::Empty<Bytes>> {
        http::Request::builder()
            .uri(path)
            .header(http::header::HOST, "downstream.test")
            .body(http_body_util::Empty::new())
            .unwrap()
    }

    #[test]
    fn strip_prefix_sets_field() {
        let client = test_client();
        let req = dummy_request("/api/users");
        let builder = ForwardBuilder::new(&client, req).strip_prefix("/api");
        assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
    }

    #[test]
    fn preserve_host_sets_flag() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).preserve_host();
        assert!(builder.preserve_host);
    }

    #[test]
    fn timeout_sets_duration() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).timeout(Duration::from_secs(5));
        assert_eq!(builder.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn phase_timeouts_set_fields() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req)
            .connect_timeout(Duration::from_secs(1))
            .first_byte_timeout(Duration::from_secs(2))
            .write_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(4));
        assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
        assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
        assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
    }

    #[test]
    fn without_message_signature_clears_signing_flag() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).without_message_signature();
        assert!(!builder.sign_final_request);
    }

    #[test]
    fn header_adds_to_extra_headers() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req)
            .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(builder.extra_headers.get("accept").unwrap(), "text/html");
    }

    #[test]
    fn forward_header_adds_to_list() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).forward_header(http::header::AUTHORIZATION);
        assert_eq!(builder.forward_headers.len(), 1);
        assert_eq!(builder.forward_headers[0], http::header::AUTHORIZATION);
    }

    #[test]
    fn remove_header_adds_to_list() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).remove_header(http::header::COOKIE);
        assert_eq!(builder.remove_headers.len(), 1);
        assert_eq!(builder.remove_headers[0], http::header::COOKIE);
    }

    #[test]
    fn upstream_sets_uri() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).upstream("http://backend:8080");
        assert_eq!(
            builder.upstream.unwrap().to_string(),
            "http://backend:8080/"
        );
    }

    #[test]
    fn upgrade_pushes_connection_and_upgrade_headers() {
        let client = test_client();
        let req = dummy_request("/ws");
        let builder = ForwardBuilder::new(&client, req).upgrade();
        assert!(builder.force_h1_upgrade);
        assert_eq!(builder.forward_headers.len(), 2);
        assert_eq!(builder.forward_headers[0], http::header::CONNECTION);
        assert_eq!(builder.forward_headers[1], http::header::UPGRADE);
    }

    #[test]
    fn on_request_hook_is_set() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).on_request(|_parts| {});
        assert!(builder.on_request.is_some());
    }

    #[test]
    fn on_response_hook_is_set() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).on_response(|_resp| {});
        assert!(builder.on_response.is_some());
    }

    #[test]
    fn chained_builder() {
        let client = test_client();
        let req = dummy_request("/api/users?page=1");
        let builder = ForwardBuilder::new(&client, req)
            .upstream("http://backend:8080")
            .strip_prefix("/api")
            .preserve_host()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(1))
            .first_byte_timeout(Duration::from_secs(2))
            .write_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(4))
            .without_message_signature()
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json"),
            )
            .forward_header(http::header::AUTHORIZATION)
            .remove_header(http::header::COOKIE);

        assert!(builder.upstream.is_some());
        assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
        assert!(builder.preserve_host);
        assert_eq!(builder.timeout, Some(Duration::from_secs(30)));
        assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
        assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
        assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
        assert!(!builder.sign_final_request);
        assert_eq!(builder.extra_headers.len(), 1);
        assert_eq!(builder.forward_headers.len(), 1);
        assert_eq!(builder.remove_headers.len(), 1);
    }

    #[test]
    fn send_without_upstream_returns_error() {
        let client = test_client();
        let req = dummy_request("/path");
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let result = ForwardBuilder::new(&client, req).send().await;
            assert!(result.is_err());
            match result.unwrap_err() {
                crate::error::AioductError::InvalidUrl(msg) => assert!(msg.contains("no upstream")),
                other => panic!("expected InvalidUrl, got: {other:?}"),
            }
        });
    }

    #[test]
    fn send_with_upstream_no_authority_returns_error() {
        let client = test_client();
        let req = dummy_request("/path");
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let result = ForwardBuilder::new(&client, req)
                .upstream("/just-a-path")
                .send()
                .await;
            match result.unwrap_err() {
                crate::error::AioductError::InvalidUrl(msg) => {
                    assert!(msg.contains("upstream has no authority"));
                }
                other => panic!("expected InvalidUrl, got: {other:?}"),
            }
        });
    }

    #[test]
    fn send_with_invalid_upstream_returns_recorded_error() {
        let client = test_client();
        let req = dummy_request("/path");
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let result = ForwardBuilder::new(&client, req)
                .upstream("http://bad host")
                .send()
                .await;
            match result.unwrap_err() {
                crate::error::AioductError::InvalidUrl(msg) => {
                    assert!(msg.contains("invalid forward upstream"));
                }
                other => panic!("expected InvalidUrl, got: {other:?}"),
            }
        });
    }
}
