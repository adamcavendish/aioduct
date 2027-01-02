use http::header::HeaderMap;
use http::{Method, Uri, Version};
use http_body::Body;

use crate::mode::ExecutionMode;
use crate::pool::ProtocolHint;

#[derive(Clone, Default)]
struct ReplayableRequestMetadata {
    retry_dispatch: Option<super::RetryDispatch>,
    rejected_alias: Option<std::sync::Arc<crate::pool::RejectedAlias>>,
    recovery_421: Option<super::replay::Recovery421>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    forbid_zero_rtt: Option<super::replay::ForbidZeroRtt>,
    observation_attempt_counter: Option<crate::observer::RequestAttemptCounter>,
    attempt_observer: Option<crate::observer::AttemptObserver>,
    protocol_hint: Option<ProtocolHint>,
    extended_connect_protocol: Option<crate::http2::Protocol>,
    deferred_te: Option<crate::forward::dispatch_plan::DeferredTe>,
    deferred_forward_framing: Option<crate::forward::dispatch_plan::DeferredForwardFraming>,
    deferred_forward_trailers: Option<crate::forward::dispatch_plan::DeferredForwardTrailers>,
    deferred_forward_target: Option<crate::forward::dispatch_plan::DeferredForwardTarget>,
    forward_signing_target: Option<crate::forward::dispatch_plan::ForwardSigningTarget>,
}

impl ReplayableRequestMetadata {
    fn capture(extensions: &http::Extensions) -> Self {
        if extensions.is_empty() {
            return Self::default();
        }
        Self {
            retry_dispatch: extensions.get::<super::RetryDispatch>().cloned(),
            rejected_alias: extensions
                .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
                .cloned(),
            recovery_421: extensions.get::<super::replay::Recovery421>().copied(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            forbid_zero_rtt: extensions.get::<super::replay::ForbidZeroRtt>().copied(),
            observation_attempt_counter: extensions
                .get::<crate::observer::RequestAttemptCounter>()
                .cloned(),
            attempt_observer: extensions
                .get::<crate::observer::AttemptObserver>()
                .cloned(),
            protocol_hint: extensions.get::<ProtocolHint>().copied(),
            extended_connect_protocol: extensions.get::<crate::http2::Protocol>().cloned(),
            deferred_te: extensions
                .get::<crate::forward::dispatch_plan::DeferredTe>()
                .copied(),
            deferred_forward_framing: extensions
                .get::<crate::forward::dispatch_plan::DeferredForwardFraming>()
                .copied(),
            deferred_forward_trailers: extensions
                .get::<crate::forward::dispatch_plan::DeferredForwardTrailers>()
                .cloned(),
            deferred_forward_target: extensions
                .get::<crate::forward::dispatch_plan::DeferredForwardTarget>()
                .cloned(),
            forward_signing_target: extensions
                .get::<crate::forward::dispatch_plan::ForwardSigningTarget>()
                .cloned(),
        }
    }

    fn restore(self, extensions: &mut http::Extensions) {
        if let Some(dispatch) = self.retry_dispatch {
            extensions.insert(dispatch);
        }
        if let Some(alias) = self.rejected_alias {
            extensions.insert(alias);
        }
        if let Some(recovery) = self.recovery_421 {
            extensions.insert(recovery);
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if let Some(forbid) = self.forbid_zero_rtt {
            extensions.insert(forbid);
        }
        if let Some(counter) = self.observation_attempt_counter {
            extensions.insert(counter);
        }
        if let Some(observer) = self.attempt_observer {
            extensions.insert(observer);
        }
        if let Some(protocol_hint) = self.protocol_hint {
            extensions.insert(protocol_hint);
        }
        if let Some(protocol) = self.extended_connect_protocol {
            extensions.insert(protocol);
        }
        if let Some(deferred_te) = self.deferred_te {
            extensions.insert(deferred_te);
        }
        if let Some(framing) = self.deferred_forward_framing {
            extensions.insert(framing);
        }
        if let Some(trailers) = self.deferred_forward_trailers {
            extensions.insert(trailers);
        }
        if let Some(target) = self.deferred_forward_target {
            extensions.insert(target);
        }
        if let Some(target) = self.forward_signing_target {
            extensions.insert(target);
        }
    }
}

/// Cloneable request state owned by aioduct and required for replay.
///
/// Unknown user extensions are intentionally excluded: `http::Extensions`
/// cannot be cloned in general, and replay must not guess their semantics.
#[derive(Clone)]
pub(super) struct ReplayableRequestHead {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    preserve_content_length: bool,
    metadata: ReplayableRequestMetadata,
}

impl ReplayableRequestHead {
    pub(super) fn capture<B>(request: &http::Request<B>) -> Self
    where
        B: Body,
    {
        let preserve_content_length = request.body().size_hint().exact().is_some_and(|length| {
            crate::message_framing::known_h1_content_length(request.headers()) == Some(length)
        });
        Self {
            method: request.method().clone(),
            uri: request.uri().clone(),
            version: request.version(),
            headers: request.headers().clone(),
            preserve_content_length,
            metadata: ReplayableRequestMetadata::capture(request.extensions()),
        }
    }

    pub(super) fn method(&self) -> &Method {
        &self.method
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn uri(&self) -> &Uri {
        &self.uri
    }

    pub(super) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(super) fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub(super) fn into_request<B>(self, body: B) -> http::Request<B> {
        let mut request = http::Request::new(body);
        *request.method_mut() = self.method;
        *request.uri_mut() = self.uri;
        *request.version_mut() = self.version;
        *request.headers_mut() = self.headers;
        request
            .headers_mut()
            .remove(http::header::TRANSFER_ENCODING);
        if !self.preserve_content_length {
            request.headers_mut().remove(http::header::CONTENT_LENGTH);
        }
        self.metadata.restore(request.extensions_mut());
        request
    }
}

pub(super) fn replay_request<M: ExecutionMode>(
    head: ReplayableRequestHead,
    replay_body: Option<&bytes::Bytes>,
) -> http::Request<M::BoxBody> {
    let body = M::full_body(replay_body.cloned().unwrap_or_default());
    head.into_request(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct UnknownExtension(&'static str);

    #[test]
    fn replay_preserves_owned_protocol_metadata_only() {
        let mut request = http::Request::builder()
            .method(Method::CONNECT)
            .uri("https://example.com/tunnel")
            .version(Version::HTTP_2)
            .header(http::header::CONTENT_LENGTH, "7")
            .header(http::header::TRANSFER_ENCODING, "chunked")
            .header("x-request", "preserved")
            .body(http_body_util::Full::new(bytes::Bytes::from_static(
                b"payload",
            )))
            .unwrap();
        request.extensions_mut().insert(ProtocolHint::H2c);
        request
            .extensions_mut()
            .insert(crate::http2::Protocol::from_static("websocket"));
        request
            .extensions_mut()
            .insert(UnknownExtension("not replayable"));

        let replay = ReplayableRequestHead::capture(&request).into_request(());

        assert_eq!(replay.method(), Method::CONNECT);
        assert_eq!(replay.uri(), "https://example.com/tunnel");
        assert_eq!(replay.version(), Version::HTTP_2);
        assert_eq!(replay.headers()["x-request"], "preserved");
        assert!(!replay.headers().contains_key(http::header::CONTENT_LENGTH));
        assert!(
            !replay
                .headers()
                .contains_key(http::header::TRANSFER_ENCODING)
        );
        assert_eq!(
            replay.extensions().get::<ProtocolHint>(),
            Some(&ProtocolHint::H2c)
        );
        assert_eq!(
            replay
                .extensions()
                .get::<crate::http2::Protocol>()
                .map(crate::http2::Protocol::as_str),
            Some("websocket")
        );
        assert!(replay.extensions().get::<UnknownExtension>().is_none());
    }

    #[test]
    fn replay_preserves_matching_unambiguous_content_length() {
        let request = http::Request::builder()
            .header(http::header::CONTENT_LENGTH, "7")
            .body(http_body_util::Full::new(bytes::Bytes::from_static(
                b"payload",
            )))
            .unwrap();

        let replay = ReplayableRequestHead::capture(&request).into_request(());

        assert_eq!(replay.headers()[http::header::CONTENT_LENGTH], "7");
    }
}
