use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ::wasmtime_wasi_http::p2::body::{HyperIncomingBody, HyperOutgoingBody};
use ::wasmtime_wasi_http::p2::types::IncomingResponse;
use ::wasmtime_wasi_http::{Error as ErrorCode, RequestOptions, WasiHttpHooks};
use http::header::{HOST, HeaderValue};
use http_body_util::BodyExt;

#[cfg(feature = "tokio")]
use super::TokioTransportBuilder;
use super::transport::HostForwardOptions;
use super::{
    ExactOriginPolicy, RejectionReason, RequestBodyErrorSlot, RequestLimitBody, ResponseLimitBody,
    WasiHostError, WasiHostTransport, map_aioduct_error, map_wasi_body_error_into_slot,
};
use crate::core::time::MonoTime;

struct WasiHttpHostInner {
    transport: Box<dyn WasiHostTransport>,
    policy: ExactOriginPolicy,
    deadline: Option<MonoTime>,
}

/// Host-side implementation of Wasmtime's WASI HTTP hooks.
#[derive(Clone)]
pub struct WasiHttpHost {
    inner: Arc<WasiHttpHostInner>,
}

impl std::fmt::Debug for WasiHttpHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiHttpHost")
            .field("policy", &self.inner.policy)
            .finish_non_exhaustive()
    }
}

impl WasiHttpHost {
    /// Create a new host hook builder.
    pub fn builder() -> WasiHttpHostBuilder {
        WasiHttpHostBuilder::default()
    }

    pub(crate) async fn send_inner(
        self,
        request: hyper::Request<HyperOutgoingBody>,
        config: RequestOptions,
    ) -> Result<IncomingResponse, ErrorCode> {
        let (native_request, body_error_slot) = self.prepare_request(request)?;
        let inner = &self.inner;
        // Wasmtime passes unset guest options through to the host hook.
        // Retain the ten-minute defaults previously applied by its P2 handler.
        let default_timeout = Duration::from_secs(600);
        let total_timeout = match inner.deadline {
            Some(deadline) => Some(
                inner
                    .policy
                    .deadline_remaining(deadline, inner.transport.clock().now())?,
            ),
            None => None,
        };
        let cap = |guest: Option<Duration>| {
            let requested = guest.unwrap_or(default_timeout);
            total_timeout.map_or(requested, |remaining| requested.min(remaining))
        };
        let options = HostForwardOptions {
            upstream: inner.policy.origin_uri.clone(),
            deadline: inner.deadline,
            timeout: total_timeout,
            connect_timeout: cap(config.connect_timeout),
            first_byte_timeout: cap(config.first_byte_timeout),
            write_timeout: total_timeout,
            read_timeout: cap(config.between_bytes_timeout),
        };

        let response = inner
            .transport
            .forward_wasi_http(native_request, options)
            .await
            .map_err(|error| {
                let expired = inner
                    .deadline
                    .is_some_and(|deadline| inner.transport.clock().now() >= deadline);
                inner
                    .policy
                    .map_forward_error(error, &body_error_slot, expired)
            })?;
        // Recheck the host deadline after receiving response headers so a
        // response arriving at or after `deadline` (including empty bodies or
        // channel handoffs) never bypasses host deadline enforcement.
        if let Some(deadline) = inner.deadline {
            inner
                .policy
                .deadline_remaining(deadline, inner.transport.clock().now())?;
        }
        inner
            .policy
            .check_response_header_limit(response.response.headers())?;

        let worker = response.worker;
        let (parts, body) = response.response.into_parts();
        let mut body: HyperIncomingBody = body.map_err(map_aioduct_error).boxed_unsync();

        if inner.policy.body_limit.is_some() || inner.policy.header_limit.is_some() {
            body = ResponseLimitBody::new_policy(
                body,
                inner.policy.body_limit,
                inner.policy.header_limit,
                inner.policy.rejection_observer.clone(),
            )
            .boxed_unsync();
        }
        if let Some(deadline) = inner.deadline {
            body = inner.transport.apply_response_deadline(
                body,
                deadline,
                inner.policy.rejection_observer.clone(),
            );
        }

        Ok(IncomingResponse {
            resp: hyper::Response::from_parts(parts, body),
            worker,
        })
    }

    fn prepare_request(
        &self,
        request: hyper::Request<HyperOutgoingBody>,
    ) -> Result<
        (
            http::Request<crate::body::BoxBodySend>,
            RequestBodyErrorSlot,
        ),
        ErrorCode,
    > {
        let policy = &self.inner.policy;
        policy.validate_origin(request.uri())?;
        policy.check_request_headers(request.headers())?;
        policy.check_request_header_limit(request.headers())?;
        policy.check_request_body_known_limit(request.headers(), request.body())?;

        let (mut parts, body) = request.into_parts();
        if parts.version == http::Version::HTTP_11 && !parts.headers.contains_key(HOST) {
            let authority = parts
                .uri
                .authority()
                .ok_or(ErrorCode::HttpRequestUriInvalid)?;
            let host = HeaderValue::try_from(authority.as_str())
                .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
            parts.headers.insert(HOST, host);
        }
        for name in policy.injected_headers.keys() {
            if parts.headers.contains_key(name) {
                return Err(policy.request_denied(RejectionReason::ProtectedHeader));
            }
        }
        for (name, value) in &policy.injected_headers {
            parts.headers.insert(name, value.clone());
        }
        policy.check_request_header_limit(&parts.headers)?;

        let body_error_slot = RequestBodyErrorSlot::new();
        let body_slot_for_map = body_error_slot.clone();
        let mut body: crate::body::BoxBodySend = Box::pin(
            body.map_err(move |code| map_wasi_body_error_into_slot(&body_slot_for_map, code)),
        );
        body = Box::pin(RequestLimitBody::new_policy(
            body,
            policy.body_limit,
            policy,
            body_error_slot.clone(),
        ));

        Ok((http::Request::from_parts(parts, body), body_error_slot))
    }
}

impl WasiHttpHooks for WasiHttpHost {
    fn set_host_header(&mut self) -> bool {
        // Validate guest headers before deriving Host from the allowed URI in
        // prepare_request. Wasmtime's default injection would look guest-supplied.
        false
    }

    fn send_request(
        &mut self,
        request: hyper::Request<HyperOutgoingBody>,
        config: Option<RequestOptions>,
        response_done: Box<dyn Future<Output = Result<(), ErrorCode>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        hyper::Response<HyperIncomingBody>,
                        Box<dyn Future<Output = Result<(), ErrorCode>> + Send>,
                    ),
                    ErrorCode,
                >,
            > + Send,
    > {
        let host = self.clone();
        Box::new(async move {
            let IncomingResponse { resp, worker } =
                host.send_inner(request, config.unwrap_or_default()).await?;
            // Wasmtime retains this future with the response body. Keep the
            // Local transport worker owned until that task completes or drops.
            let completion: Box<dyn Future<Output = Result<(), ErrorCode>> + Send> =
                Box::new(async move {
                    Pin::from(response_done).await?;
                    if let Some(worker) = worker {
                        worker.await;
                    }
                    Ok(())
                });
            Ok((resp, completion))
        })
    }

    fn forbidden_header_filter(&mut self) -> ::wasmtime_wasi_http::ForbiddenHeaderFilter {
        let policy = self.inner.policy.clone();
        Arc::new(move |name| {
            policy.is_protected_request_header(name) || policy.is_denied_request_header(name)
        })
    }
}

/// Builder for [`WasiHttpHost`].
#[derive(Default)]
#[must_use = "call .build() to create the host"]
pub struct WasiHttpHostBuilder {
    transport: Option<TransportConfig>,
    policy: Option<ExactOriginPolicy>,
}

impl std::fmt::Debug for WasiHttpHostBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiHttpHostBuilder")
            .field("has_transport", &self.transport.is_some())
            .field("policy", &self.policy)
            .finish()
    }
}

impl WasiHttpHostBuilder {
    /// Use a built native `aioduct` transport for outbound host requests.
    pub fn transport<T>(mut self, transport: T) -> Self
    where
        T: WasiHostTransport,
    {
        self.transport = Some(TransportConfig::Built(Box::new(transport)));
        self
    }

    /// Use an `aioduct` Tokio transport builder for outbound host requests.
    #[cfg(feature = "tokio")]
    pub fn transport_builder(mut self, transport: TokioTransportBuilder) -> Self {
        self.transport = Some(TransportConfig::TokioBuilder(Box::new(transport)));
        self
    }

    /// Set the host-owned request policy.
    pub fn policy(mut self, policy: ExactOriginPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Build the Wasmtime WASI HTTP hook.
    ///
    /// When [`ExactOriginPolicy::lifetime`] is configured, this anchors the
    /// host-wide deadline once against the transport's monotonic clock. Leaving
    /// `lifetime` unset avoids reading the clock at build time.
    pub fn build(self) -> Result<WasiHttpHost, crate::AioductError> {
        let policy = self.policy.ok_or(WasiHostError::MissingPolicy)?;
        policy.validate_config()?;
        let transport = match self.transport {
            Some(TransportConfig::Built(transport)) => transport,
            #[cfg(feature = "tokio")]
            Some(TransportConfig::TokioBuilder(builder)) => Box::new((*builder).build()?),
            None => default_transport()?,
        };
        let deadline = policy
            .lifetime
            .map(|lifetime| transport.clock().now().saturating_add(lifetime));
        Ok(WasiHttpHost {
            inner: Arc::new(WasiHttpHostInner {
                transport,
                policy,
                deadline,
            }),
        })
    }
}

enum TransportConfig {
    Built(Box<dyn WasiHostTransport>),
    #[cfg(feature = "tokio")]
    TokioBuilder(Box<TokioTransportBuilder>),
}

#[cfg(feature = "tokio")]
fn default_transport() -> Result<Box<dyn WasiHostTransport>, crate::AioductError> {
    Ok(Box::new(crate::TokioClient::builder().build()?))
}

#[cfg(not(feature = "tokio"))]
fn default_transport() -> Result<Box<dyn WasiHostTransport>, crate::AioductError> {
    Err(WasiHostError::MissingTransport.into())
}
