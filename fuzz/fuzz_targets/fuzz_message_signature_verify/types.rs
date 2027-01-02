use http::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};

use aioduct::__fuzz::digest_fields::{
    CONTENT_DIGEST, compute_sha256, insert_sha256_content_digest,
};
use aioduct::__fuzz::message_signatures::{
    MessageSignatureComponentKind, SIGNATURE, SIGNATURE_INPUT, component_comparison_key,
    component_dictionary_key, component_has_related_request_parameter,
    component_has_trailer_parameter, component_kind,
};
use aioduct::error::AioductError;
use aioduct::message_signatures::{
    MessageSignature, MessageSignatureComponent, MessageSignatureComponentParameter,
    MessageSignatureRequestContext, MessageSignatureResponseContext,
    MessageSignatureStructuredFieldType, MessageSignatureVerificationInput,
    MessageSignatureVerificationPolicy,
};

pub(crate) const TEST_KEY: &[u8] = b"aioduct-fuzz-hmac-sha256-key-v1";
pub(crate) const WRONG_KEY: &[u8] = b"aioduct-fuzz-hmac-sha256-key-v2";
pub(crate) const MAX_STRUCTURED_FIELDS_INTEGER: u64 = 999_999_999_999_999;

pub(crate) const PLAIN_REQ_HEADER: &str = "x-sig-data";
pub(crate) const PLAIN_RESP_HEADER: &str = "x-resp-data";
pub(crate) const PLAIN_REQ_TRAILER: &str = "x-sig-trailer";
pub(crate) const PLAIN_RESP_TRAILER: &str = "x-resp-trailer";

/// Target message context for structured verification fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FuzzMessageKind {
    /// Sign and verify a standalone request.
    Request,
    /// Sign and verify a standalone response.
    Response,
    /// Sign and verify a response bound to a related request.
    RequestResponse,
}

/// Signer dispatch mode for `AutomaticMessageSignature` fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FuzzSignerMode {
    /// Synchronous `MessageSignatureSigner`.
    Sync,
    /// Send-compatible `MessageSignatureAsyncSigner`.
    AsyncSend,
    /// Local-only `MessageSignatureLocalAsyncSigner`.
    AsyncLocal,
}

/// Covered component descriptor for structured verification and signing fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FuzzComponentSpec {
    /// `@method`.
    Method { related_request: bool },
    /// `@scheme`.
    Scheme { related_request: bool },
    /// `@authority`.
    Authority { related_request: bool },
    /// `@request-target`.
    RequestTarget { related_request: bool },
    /// `@target-uri`.
    TargetUri { related_request: bool },
    /// `@path`.
    Path { related_request: bool },
    /// `@query`.
    Query { related_request: bool },
    /// `@query-param;name="foo"`.
    QueryParam { related_request: bool },
    /// `@status`.
    Status { related_request: bool },
    /// Plain `host` header.
    Host {
        trailer: bool,
        related_request: bool,
    },
    /// Plain `content-type` header.
    ContentType {
        trailer: bool,
        related_request: bool,
    },
    /// Dedicated plain header (`x-sig-data` or `x-resp-data`).
    PlainHeader {
        trailer: bool,
        related_request: bool,
    },
    /// Dedicated plain trailer (`x-sig-trailer` or `x-resp-trailer`).
    PlainTrailer { related_request: bool },
    /// Multi-value header (`x-multi`) optionally with `;bs`.
    MultiHeader {
        byte_sequence: bool,
        trailer: bool,
        related_request: bool,
    },
    /// Dictionary structured field (`example-dict`) with `;sf`.
    StructuredDict {
        trailer: bool,
        related_request: bool,
    },
    /// Dictionary member (`example-dict;key=...`).
    StructuredDictKey {
        key_index: u8,
        with_sf: bool,
        trailer: bool,
        related_request: bool,
    },
    /// List structured field (`example-list`) with `;sf`.
    StructuredList {
        trailer: bool,
        related_request: bool,
    },
    /// Item structured field (`example-item`) with `;sf`.
    StructuredItem {
        trailer: bool,
        related_request: bool,
    },
    /// `content-digest` header or trailer, optionally keyed to `sha-256` or `sha-512`.
    ContentDigest {
        key_mode: u8,
        trailer: bool,
        related_request: bool,
    },
    /// `signature-input` header (useful for `prepare_headers` label removal checks).
    SignatureInput,
    /// `signature` header (useful for `prepare_headers` label removal checks).
    SignatureHeader,
}

/// Structured input driving verification policy and tamper invariants.
#[derive(Clone, Debug)]
pub(crate) struct FuzzVerificationSpec {
    /// Request vs response vs request-response mode.
    pub kind: FuzzMessageKind,
    /// Signature label (must be a valid RFC 9651 dictionary key to proceed).
    pub label: String,
    /// Covered component specifications.
    pub components: Vec<FuzzComponentSpec>,
    /// Optional `created` parameter.
    pub created: Option<u64>,
    /// Optional `expires` parameter.
    pub expires: Option<u64>,
    /// Optional `nonce` parameter.
    pub nonce: Option<String>,
    /// Optional `alg` parameter.
    pub algorithm: Option<String>,
    /// Optional `keyid` parameter.
    pub key_id: Option<String>,
    /// Optional `tag` parameter.
    pub tag: Option<String>,
    /// Policy `validation_time`.
    pub validation_time: Option<u64>,
    /// Policy `max_age`.
    pub max_age: Option<u64>,
    /// Policy `clock_skew`.
    pub clock_skew: u64,
    /// Policy `require_created`.
    pub require_created: bool,
    /// Whether to configure `required_component(s)` via iterator setter.
    pub use_iter_setters: bool,
    /// Whether to attach a sibling valid signature with label `"other"`.
    pub include_sibling_signature: bool,
    /// Whether to attach trailers to request/response contexts.
    pub attach_trailers: bool,
    /// Whether to attach body bytes to request/response contexts.
    pub attach_body: bool,
    /// Whether to include a second digest member (`sha-512`) alongside `sha-256`.
    pub include_extra_digest_alg: bool,
    /// Request body bytes.
    pub request_body: Vec<u8>,
    /// Response body bytes.
    pub response_body: Vec<u8>,
}

/// Structured input driving `AutomaticMessageSignature` invariants.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub(crate) struct FuzzAutomaticSpec {
    /// Signer mode (`Sync`, `AsyncSend`, `AsyncLocal`).
    pub signer_mode: FuzzSignerMode,
    /// Signature label.
    pub label: String,
    /// Covered components.
    pub components: Vec<FuzzComponentSpec>,
    /// Optional `created` parameter.
    pub created: Option<u64>,
    /// Optional `alg` parameter.
    pub algorithm: Option<String>,
    /// Optional `keyid` parameter.
    pub key_id: Option<String>,
    /// Pre-existing signature state before `prepare_*`: 0 = none, 1 = same label,
    /// 2 = same + sibling `"keep"`, 3 = malformed `Signature-Input`, 4 = mismatched labels.
    pub preexisting_state: u8,
    /// Whether to verify response preparation instead of request preparation.
    pub response_mode: bool,
}

/// Compute a deterministic RFC 2104 HMAC-SHA256 tag using `crate::compute_sha256`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = compute_sha256(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + message.len());
    for byte in key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = compute_sha256(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + inner_hash.len());
    for byte in key_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    compute_sha256(&outer)
}

pub(crate) fn verify_hmac(
    key: &[u8],
    input: MessageSignatureVerificationInput<'_>,
) -> Result<bool, AioductError> {
    let expected = hmac_sha256(key, input.signature_base());
    Ok(constant_time_eq(input.signature(), &expected))
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(crate) fn make_component(spec: FuzzComponentSpec) -> MessageSignatureComponent {
    let mut component = match spec {
        FuzzComponentSpec::Method { .. } => MessageSignatureComponent::method(),
        FuzzComponentSpec::Scheme { .. } => MessageSignatureComponent::scheme(),
        FuzzComponentSpec::Authority { .. } => MessageSignatureComponent::authority(),
        FuzzComponentSpec::RequestTarget { .. } => MessageSignatureComponent::request_target(),
        FuzzComponentSpec::TargetUri { .. } => MessageSignatureComponent::target_uri(),
        FuzzComponentSpec::Path { .. } => MessageSignatureComponent::path(),
        FuzzComponentSpec::Query { .. } => MessageSignatureComponent::query(),
        FuzzComponentSpec::QueryParam { .. } => MessageSignatureComponent::query_param("foo")
            .unwrap_or_else(|_| MessageSignatureComponent::query()),
        FuzzComponentSpec::Status { .. } => MessageSignatureComponent::status(),
        FuzzComponentSpec::Host { .. } => MessageSignatureComponent::header(HOST),
        FuzzComponentSpec::ContentType { .. } => MessageSignatureComponent::header(CONTENT_TYPE),
        FuzzComponentSpec::PlainHeader { .. } => {
            MessageSignatureComponent::header(HeaderName::from_static(PLAIN_REQ_HEADER))
        }
        FuzzComponentSpec::PlainTrailer { .. } => {
            MessageSignatureComponent::header(HeaderName::from_static(PLAIN_REQ_TRAILER)).trailer()
        }
        FuzzComponentSpec::MultiHeader { byte_sequence, .. } => {
            let mut h = MessageSignatureComponent::header(HeaderName::from_static("x-multi"));
            if byte_sequence {
                h = h.byte_sequence();
            }
            h
        }
        FuzzComponentSpec::StructuredDict { .. } => {
            MessageSignatureComponent::header(HeaderName::from_static("example-dict"))
                .structured_dictionary()
        }
        FuzzComponentSpec::StructuredDictKey {
            key_index, with_sf, ..
        } => {
            let key = match key_index % 3 {
                0 => "a",
                1 => "b",
                _ => "c",
            };
            let mut h = MessageSignatureComponent::header(HeaderName::from_static("example-dict"));
            if with_sf {
                h = h.structured_dictionary();
            }
            h.key(key).unwrap_or_else(|_| {
                MessageSignatureComponent::header(HeaderName::from_static("example-dict"))
            })
        }
        FuzzComponentSpec::StructuredList { .. } => {
            MessageSignatureComponent::header(HeaderName::from_static("example-list"))
                .structured_list()
        }
        FuzzComponentSpec::StructuredItem { .. } => {
            MessageSignatureComponent::header(HeaderName::from_static("example-item"))
                .structured_item()
        }
        FuzzComponentSpec::ContentDigest { key_mode, .. } => {
            let h = MessageSignatureComponent::header(HeaderName::from_static(CONTENT_DIGEST));
            match key_mode % 3 {
                1 => h.key("sha-256").unwrap_or_else(|_| {
                    MessageSignatureComponent::header(HeaderName::from_static(CONTENT_DIGEST))
                }),
                2 => h.key("sha-512").unwrap_or_else(|_| {
                    MessageSignatureComponent::header(HeaderName::from_static(CONTENT_DIGEST))
                }),
                _ => h,
            }
        }
        FuzzComponentSpec::SignatureInput => {
            MessageSignatureComponent::header(HeaderName::from_static(SIGNATURE_INPUT))
        }
        FuzzComponentSpec::SignatureHeader => {
            MessageSignatureComponent::header(HeaderName::from_static(SIGNATURE))
        }
    };

    match spec {
        FuzzComponentSpec::Method { related_request }
        | FuzzComponentSpec::Scheme { related_request }
        | FuzzComponentSpec::Authority { related_request }
        | FuzzComponentSpec::RequestTarget { related_request }
        | FuzzComponentSpec::TargetUri { related_request }
        | FuzzComponentSpec::Path { related_request }
        | FuzzComponentSpec::Query { related_request }
        | FuzzComponentSpec::QueryParam { related_request }
        | FuzzComponentSpec::Status { related_request } => {
            if related_request {
                component = component.related_request();
            }
        }
        FuzzComponentSpec::Host {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::ContentType {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::PlainHeader {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::MultiHeader {
            trailer,
            related_request,
            ..
        }
        | FuzzComponentSpec::StructuredDict {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::StructuredDictKey {
            trailer,
            related_request,
            ..
        }
        | FuzzComponentSpec::StructuredList {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::StructuredItem {
            trailer,
            related_request,
        }
        | FuzzComponentSpec::ContentDigest {
            trailer,
            related_request,
            ..
        } => {
            if trailer {
                component = component.trailer();
            }
            if related_request {
                component = component.related_request();
            }
        }
        FuzzComponentSpec::PlainTrailer { related_request } => {
            if related_request {
                component = component.related_request();
            }
        }
        FuzzComponentSpec::SignatureInput | FuzzComponentSpec::SignatureHeader => {}
    }

    component
}

pub(crate) fn make_component_for_kind(
    spec: FuzzComponentSpec,
    kind: FuzzMessageKind,
) -> MessageSignatureComponent {
    match spec {
        FuzzComponentSpec::PlainHeader {
            trailer,
            related_request,
        } => {
            let name = if matches!(kind, FuzzMessageKind::Response)
                || (matches!(kind, FuzzMessageKind::RequestResponse) && !related_request)
            {
                PLAIN_RESP_HEADER
            } else {
                PLAIN_REQ_HEADER
            };
            let mut h = MessageSignatureComponent::header(HeaderName::from_static(name));
            if trailer {
                h = h.trailer();
            }
            if related_request {
                h = h.related_request();
            }
            h
        }
        FuzzComponentSpec::PlainTrailer { related_request } => {
            let name = if matches!(kind, FuzzMessageKind::Response)
                || (matches!(kind, FuzzMessageKind::RequestResponse) && !related_request)
            {
                PLAIN_RESP_TRAILER
            } else {
                PLAIN_REQ_TRAILER
            };
            let mut h = MessageSignatureComponent::header(HeaderName::from_static(name)).trailer();
            if related_request {
                h = h.related_request();
            }
            h
        }
        other => make_component(other),
    }
}

pub(crate) fn sample_headers(is_response: bool, body: &[u8], extra_digest_alg: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if is_response {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(PLAIN_RESP_HEADER),
            HeaderValue::from_static("response-value-alpha"),
        );
    } else {
        headers.insert(HOST, HeaderValue::from_static("example.com"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(PLAIN_REQ_HEADER),
            HeaderValue::from_static("request-value-alpha"),
        );
    }
    headers.insert(
        HeaderName::from_static("example-dict"),
        HeaderValue::from_static("a=1, b=(2 3), c=\"hello\""),
    );
    headers.insert(
        HeaderName::from_static("example-list"),
        HeaderValue::from_static("foo, bar;baz=1"),
    );
    headers.insert(
        HeaderName::from_static("example-item"),
        HeaderValue::from_static("42;ok"),
    );
    headers.append(
        HeaderName::from_static("x-multi"),
        HeaderValue::from_static("first"),
    );
    headers.append(
        HeaderName::from_static("x-multi"),
        HeaderValue::from_static("second"),
    );
    insert_sha256_content_digest(&mut headers, body);
    if extra_digest_alg {
        headers.append(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static("sha-512=:AAAA:"),
        );
    }
    headers
}

pub(crate) fn sample_trailers(is_response: bool, body: &[u8], extra_digest_alg: bool) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    if is_response {
        trailers.insert(
            HeaderName::from_static(PLAIN_RESP_TRAILER),
            HeaderValue::from_static("resp-trailer-alpha"),
        );
    } else {
        trailers.insert(
            HeaderName::from_static(PLAIN_REQ_TRAILER),
            HeaderValue::from_static("req-trailer-alpha"),
        );
    }
    trailers.insert(
        HeaderName::from_static("example-dict"),
        HeaderValue::from_static("a=1, b=(2 3), c=\"hello\""),
    );
    trailers.insert(
        HeaderName::from_static("example-list"),
        HeaderValue::from_static("foo, bar;baz=1"),
    );
    trailers.insert(
        HeaderName::from_static("example-item"),
        HeaderValue::from_static("42;ok"),
    );
    trailers.insert(HOST, HeaderValue::from_static("example.com"));
    trailers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    trailers.append(
        HeaderName::from_static("x-multi"),
        HeaderValue::from_static("tr-one"),
    );
    trailers.append(
        HeaderName::from_static("x-multi"),
        HeaderValue::from_static("tr-two"),
    );
    insert_sha256_content_digest(&mut trailers, body);
    if extra_digest_alg {
        trailers.append(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static("sha-512=:BBBB:"),
        );
    }
    trailers
}

pub(crate) fn structured_field_types() -> [(HeaderName, MessageSignatureStructuredFieldType); 3] {
    [
        (
            HeaderName::from_static("example-dict"),
            MessageSignatureStructuredFieldType::Dictionary,
        ),
        (
            HeaderName::from_static("example-list"),
            MessageSignatureStructuredFieldType::List,
        ),
        (
            HeaderName::from_static("example-item"),
            MessageSignatureStructuredFieldType::Item,
        ),
    ]
}

pub(crate) fn apply_structured_field_types(
    mut policy: MessageSignatureVerificationPolicy,
    use_iter: bool,
) -> MessageSignatureVerificationPolicy {
    if use_iter {
        policy = policy.structured_field_types_iter(structured_field_types());
    } else {
        for (name, field_type) in structured_field_types() {
            policy = policy.structured_field_type(name, field_type);
        }
    }
    policy
}

pub(crate) fn tamper_single_byte(bytes: &mut Vec<u8>) {
    if let Some(first) = bytes.first_mut() {
        *first ^= 0x01;
    } else {
        bytes.push(0x42);
    }
}

pub(crate) fn flip_header_value_byte(headers: &mut HeaderMap, name: HeaderName) -> bool {
    let Some(existing) = headers.get(&name).cloned() else {
        return false;
    };
    let mut bytes = existing.as_bytes().to_vec();
    let Some(pos) = bytes.iter().position(|b| *b != b' ' && *b != b'\t') else {
        return false;
    };
    bytes[pos] = if bytes[pos] == b'Z' { b'Y' } else { b'Z' };
    if let Ok(new_val) = HeaderValue::from_bytes(&bytes) {
        headers.insert(name, new_val);
        true
    } else {
        false
    }
}

pub(crate) fn pick_missing_component(
    covered: &[MessageSignatureComponent],
    kind: FuzzMessageKind,
) -> MessageSignatureComponent {
    let candidates: &[MessageSignatureComponent] = match kind {
        FuzzMessageKind::Request => &[
            MessageSignatureComponent::method(),
            MessageSignatureComponent::path(),
            MessageSignatureComponent::scheme(),
            MessageSignatureComponent::authority(),
            MessageSignatureComponent::header(HeaderName::from_static("x-never-covered")),
        ],
        FuzzMessageKind::Response => &[
            MessageSignatureComponent::status(),
            MessageSignatureComponent::header(HeaderName::from_static("x-never-covered")),
        ],
        FuzzMessageKind::RequestResponse => &[
            MessageSignatureComponent::status(),
            MessageSignatureComponent::method().related_request(),
            MessageSignatureComponent::header(HeaderName::from_static("x-never-covered")),
        ],
    };
    for candidate in candidates {
        let key = component_comparison_key(candidate);
        if covered.iter().all(|c| component_comparison_key(c) != key) {
            return candidate.clone();
        }
    }
    MessageSignatureComponent::header(HeaderName::from_static("x-never-covered-fallback"))
}

#[derive(Clone, Copy)]
pub(crate) struct VerifyBundle<'a> {
    pub(crate) kind: FuzzMessageKind,
    pub(crate) label: &'a str,
    pub(crate) method: &'a Method,
    pub(crate) target_uri: &'a Uri,
    pub(crate) request_target: &'a Uri,
    pub(crate) req_headers: &'a HeaderMap,
    pub(crate) req_trailers: Option<&'a HeaderMap>,
    pub(crate) req_body: Option<&'a [u8]>,
    pub(crate) status: StatusCode,
    pub(crate) resp_headers: &'a HeaderMap,
    pub(crate) resp_trailers: Option<&'a HeaderMap>,
    pub(crate) resp_body: Option<&'a [u8]>,
}

impl<'a> VerifyBundle<'a> {
    pub(crate) fn contexts(
        &self,
    ) -> (
        MessageSignatureRequestContext<'a>,
        MessageSignatureResponseContext<'a>,
    ) {
        let mut req_ctx = MessageSignatureRequestContext::new(
            self.method,
            self.target_uri,
            self.request_target,
            self.req_headers,
        );
        if let Some(tr) = self.req_trailers {
            req_ctx = req_ctx.with_trailers(tr);
        }
        if let Some(body) = self.req_body {
            req_ctx = req_ctx.with_body(body);
        }
        let mut resp_ctx = MessageSignatureResponseContext::new(self.status, self.resp_headers);
        if let Some(tr) = self.resp_trailers {
            resp_ctx = resp_ctx.with_trailers(tr);
        }
        if let Some(body) = self.resp_body {
            resp_ctx = resp_ctx.with_body(body);
        }
        (req_ctx, resp_ctx)
    }

    pub(crate) fn verify(
        &self,
        policy: &MessageSignatureVerificationPolicy,
        key: &[u8],
    ) -> Result<(), AioductError> {
        let verifier = |input: MessageSignatureVerificationInput<'_>| verify_hmac(key, input);
        let (req_ctx, resp_ctx) = self.contexts();

        match self.kind {
            FuzzMessageKind::Request => {
                if self.req_trailers.is_none() && self.req_body.is_none() {
                    policy.verify_request(
                        self.req_headers,
                        self.label,
                        self.method,
                        self.target_uri,
                        self.request_target,
                        &verifier,
                    )
                } else {
                    policy.verify_request_context(req_ctx, self.label, &verifier)
                }
            }
            FuzzMessageKind::Response => policy.verify_response(resp_ctx, self.label, &verifier),
            FuzzMessageKind::RequestResponse => {
                policy.verify_request_response(req_ctx, resp_ctx, self.label, &verifier)
            }
        }
    }

    pub(crate) fn verify_parsed(
        &self,
        policy: &MessageSignatureVerificationPolicy,
        key: &[u8],
    ) -> Result<(), AioductError> {
        let verifier = |input: MessageSignatureVerificationInput<'_>| verify_hmac(key, input);
        let (req_ctx, resp_ctx) = self.contexts();

        let sig_headers = match self.kind {
            FuzzMessageKind::Request => self.req_headers,
            FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => self.resp_headers,
        };
        let parsed = MessageSignature::from_headers(sig_headers, self.label)?;
        match self.kind {
            FuzzMessageKind::Request => {
                if self.req_trailers.is_none() && self.req_body.is_none() {
                    parsed.verify_request(
                        policy,
                        self.method,
                        self.target_uri,
                        self.request_target,
                        self.req_headers,
                        &verifier,
                    )
                } else {
                    parsed.verify_request_context(policy, req_ctx, &verifier)
                }
            }
            FuzzMessageKind::Response => parsed.verify_response(policy, resp_ctx, &verifier),
            FuzzMessageKind::RequestResponse => {
                parsed.verify_request_response(policy, req_ctx, resp_ctx, &verifier)
            }
        }
    }
}

pub(crate) fn covers_sha256_cd_for_context(
    components: &[MessageSignatureComponent],
    kind: FuzzMessageKind,
    trailer: bool,
    related_request: bool,
) -> bool {
    let cd_name = HeaderName::from_static(CONTENT_DIGEST);
    components.iter().any(|c| {
        if !matches!(component_kind(c), MessageSignatureComponentKind::Header(name) if name == cd_name) {
            return false;
        }
        let matches_target = match kind {
            FuzzMessageKind::Request => !related_request,
            FuzzMessageKind::Response => !related_request,
            FuzzMessageKind::RequestResponse => {
                component_has_related_request_parameter(c) == related_request
            }
        };
        if !matches_target || component_has_trailer_parameter(c) != trailer {
            return false;
        }
        let has_key = c
            .parameters()
            .iter()
            .any(|p| matches!(p, MessageSignatureComponentParameter::Key(_)));
        !has_key || component_dictionary_key(c) == Some("sha-256")
    })
}

pub(crate) fn covers_self_signature_header(components: &[MessageSignatureComponent]) -> bool {
    let sig_input_name = HeaderName::from_static(SIGNATURE_INPUT);
    let sig_name = HeaderName::from_static(SIGNATURE);
    components.iter().any(|c| {
        matches!(
            component_kind(c),
            MessageSignatureComponentKind::Header(name)
                if (name == sig_input_name || name == sig_name)
                    && !component_has_trailer_parameter(c)
                    && !component_has_related_request_parameter(c)
        )
    })
}

pub(crate) fn covers_plain_header_for_context(
    components: &[MessageSignatureComponent],
    name: &'static str,
    trailer: bool,
    related_request: bool,
) -> bool {
    let header_name = HeaderName::from_static(name);
    components.iter().any(|c| {
        matches!(component_kind(c), MessageSignatureComponentKind::Header(n) if n == header_name)
            && component_has_trailer_parameter(c) == trailer
            && component_has_related_request_parameter(c) == related_request
    })
}
