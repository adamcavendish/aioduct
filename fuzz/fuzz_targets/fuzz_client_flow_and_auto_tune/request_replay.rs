use aioduct::__fuzz::client_flow_and_auto_tune::{
    FuzzReplayHead, has_all_owned_replay_extensions, insert_owned_replay_extensions,
};
use aioduct::__fuzz::message_framing::known_h1_content_length;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use http::{Request, Uri};
use http_body::SizeHint;

use crate::auto_tune::{CountingHintBody, FuzzVersionSpec};
use crate::request_flow::FuzzFlowMethod;

#[derive(Clone, Debug)]
pub(crate) struct FuzzReplayInput {
    pub(crate) method: FuzzFlowMethod,
    pub(crate) uri: String,
    pub(crate) version: FuzzVersionSpec,
    pub(crate) body: Vec<u8>,
    pub(crate) exact_hint: Option<u64>,
    pub(crate) content_length_header: Option<String>,
    pub(crate) transfer_encoding_chunked: bool,
    pub(crate) include_owned_extensions: bool,
    pub(crate) include_unknown_extension: bool,
    pub(crate) local_mode: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct UnknownUserExt(u64);

pub(crate) fn check_request_replay_invariants(input: FuzzReplayInput) {
    let Ok(uri) = input.uri.parse::<Uri>() else {
        return;
    };
    let body_bytes = Bytes::copy_from_slice(&input.body);
    let hint = input
        .exact_hint
        .map_or_else(SizeHint::new, SizeHint::with_exact);

    let mut req = Request::new(CountingHintBody::new(hint));
    *req.method_mut() = input.method.into_method();
    *req.uri_mut() = uri;
    *req.version_mut() = input.version.into_version();
    req.headers_mut().insert(
        HeaderName::from_static("x-keep"),
        HeaderValue::from_static("yes"),
    );

    if let Some(cl) = &input.content_length_header
        && let Ok(val) = HeaderValue::from_str(cl)
    {
        req.headers_mut().insert(CONTENT_LENGTH, val);
    }
    if input.transfer_encoding_chunked {
        req.headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }

    let _obs_guard = input
        .include_owned_extensions
        .then(|| insert_owned_replay_extensions(&mut req));
    if input.include_unknown_extension {
        req.extensions_mut().insert(UnknownUserExt(42));
    }

    let expected_preserve_cl = input
        .exact_hint
        .is_some_and(|length| known_h1_content_length(req.headers()) == Some(length));
    let expected_cl_value = req.headers().get(CONTENT_LENGTH).cloned();

    let head = FuzzReplayHead::capture(&req);
    assert_eq!(head.method(), req.method());
    assert_eq!(head.uri(), req.uri());
    assert_eq!(
        head.headers().get("x-keep").and_then(|v| v.to_str().ok()),
        Some("yes")
    );
    let mut cloned = head.clone();
    cloned.headers_mut().insert(
        HeaderName::from_static("x-cloned"),
        HeaderValue::from_static("1"),
    );
    assert!(!head.headers().contains_key("x-cloned"));

    let parts = if input.local_mode {
        head.replay_local(Some(&body_bytes))
    } else {
        head.replay_send(Some(&body_bytes))
    };
    assert!(!parts.headers.contains_key(TRANSFER_ENCODING));
    if expected_preserve_cl {
        assert_eq!(
            parts.headers.get(CONTENT_LENGTH),
            expected_cl_value.as_ref()
        );
    } else {
        assert!(!parts.headers.contains_key(CONTENT_LENGTH));
    }
    assert!(parts.extensions.get::<UnknownUserExt>().is_none());
    if input.include_owned_extensions {
        assert!(has_all_owned_replay_extensions(&parts.extensions));
    }
}
