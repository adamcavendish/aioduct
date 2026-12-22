use http::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};

use super::component::MessageSignatureComponentKind;
use super::headers::{self, SIGNATURE, SIGNATURE_INPUT};
use super::{
    MessageSignature, MessageSignatureComponent, MessageSignatureConfig, MessageSignatureError,
    MessageSignatureRequestContext, MessageSignatureResponseContext,
    MessageSignatureStructuredFieldType, MessageSignatureVerificationInput,
    MessageSignatureVerificationPolicy,
};
use crate::digest_fields::{CONTENT_DIGEST, insert_sha256_content_digest};
use crate::error::AioductError;
use crate::sha256;

const TEST_KEY: &[u8] = b"aioduct-fuzz-hmac-sha256-key-v1";
const WRONG_KEY: &[u8] = b"aioduct-fuzz-hmac-sha256-key-v2";
const MAX_STRUCTURED_FIELDS_INTEGER: u64 = 999_999_999_999_999;

const PLAIN_REQ_HEADER: &str = "x-sig-data";
const PLAIN_RESP_HEADER: &str = "x-resp-data";
const PLAIN_REQ_TRAILER: &str = "x-sig-trailer";
const PLAIN_RESP_TRAILER: &str = "x-resp-trailer";

/// Target message context for structured verification fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzMessageKind {
    /// Sign and verify a standalone request.
    Request,
    /// Sign and verify a standalone response.
    Response,
    /// Sign and verify a response bound to a related request.
    RequestResponse,
}

/// Signer dispatch mode for `AutomaticMessageSignature` fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzSignerMode {
    /// Synchronous `MessageSignatureSigner`.
    Sync,
    /// Send-compatible `MessageSignatureAsyncSigner`.
    AsyncSend,
    /// Local-only `MessageSignatureLocalAsyncSigner`.
    AsyncLocal,
}

/// Covered component descriptor for structured verification and signing fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzComponentSpec {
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
pub struct FuzzVerificationSpec {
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
pub struct FuzzAutomaticSpec {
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

/// Compute a deterministic RFC 2104 HMAC-SHA256 tag using `crate::sha256::compute`.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = sha256::compute(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + message.len());
    for byte in key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256::compute(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + inner_hash.len());
    for byte in key_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256::compute(&outer)
}

fn verify_hmac(
    key: &[u8],
    input: MessageSignatureVerificationInput<'_>,
) -> Result<bool, AioductError> {
    let expected = hmac_sha256(key, input.signature_base());
    Ok(constant_time_eq(input.signature(), &expected))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn make_component(spec: FuzzComponentSpec) -> MessageSignatureComponent {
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

fn make_component_for_kind(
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

fn sample_headers(is_response: bool, body: &[u8], extra_digest_alg: bool) -> HeaderMap {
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

fn sample_trailers(is_response: bool, body: &[u8], extra_digest_alg: bool) -> HeaderMap {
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

fn structured_field_types() -> [(HeaderName, MessageSignatureStructuredFieldType); 3] {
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

fn apply_structured_field_types(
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

fn tamper_single_byte(bytes: &mut Vec<u8>) {
    if let Some(first) = bytes.first_mut() {
        *first ^= 0x01;
    } else {
        bytes.push(0x42);
    }
}

fn flip_header_value_byte(headers: &mut HeaderMap, name: HeaderName) -> bool {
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

fn pick_missing_component(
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
        let key = candidate.comparison_key();
        if covered.iter().all(|c| c.comparison_key() != key) {
            return candidate.clone();
        }
    }
    MessageSignatureComponent::header(HeaderName::from_static("x-never-covered-fallback"))
}

#[derive(Clone, Copy)]
struct VerifyBundle<'a> {
    kind: FuzzMessageKind,
    label: &'a str,
    method: &'a Method,
    target_uri: &'a Uri,
    request_target: &'a Uri,
    req_headers: &'a HeaderMap,
    req_trailers: Option<&'a HeaderMap>,
    req_body: Option<&'a [u8]>,
    status: StatusCode,
    resp_headers: &'a HeaderMap,
    resp_trailers: Option<&'a HeaderMap>,
    resp_body: Option<&'a [u8]>,
}

impl<'a> VerifyBundle<'a> {
    fn contexts(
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

    fn verify(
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

    fn verify_parsed(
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

fn covers_sha256_cd_for_context(
    components: &[MessageSignatureComponent],
    kind: FuzzMessageKind,
    trailer: bool,
    related_request: bool,
) -> bool {
    let cd_name = HeaderName::from_static(CONTENT_DIGEST);
    components.iter().any(|c| {
        if !matches!(c.kind(), MessageSignatureComponentKind::Header(name) if name == cd_name) {
            return false;
        }
        let matches_target = match kind {
            FuzzMessageKind::Request => !related_request,
            FuzzMessageKind::Response => !related_request,
            FuzzMessageKind::RequestResponse => {
                c.has_related_request_parameter() == related_request
            }
        };
        if !matches_target || c.has_trailer_parameter() != trailer {
            return false;
        }
        let has_key = c
            .parameters()
            .iter()
            .any(|p| matches!(p, super::MessageSignatureComponentParameter::Key(_)));
        !has_key || c.dictionary_key() == Some("sha-256")
    })
}

fn covers_self_signature_header(components: &[MessageSignatureComponent]) -> bool {
    let sig_input_name = HeaderName::from_static(SIGNATURE_INPUT);
    let sig_name = HeaderName::from_static(SIGNATURE);
    components.iter().any(|c| {
        matches!(
            c.kind(),
            MessageSignatureComponentKind::Header(name)
                if (name == sig_input_name || name == sig_name)
                    && !c.has_trailer_parameter()
                    && !c.has_related_request_parameter()
        )
    })
}

fn covers_plain_header_for_context(
    components: &[MessageSignatureComponent],
    name: &'static str,
    trailer: bool,
    related_request: bool,
) -> bool {
    let header_name = HeaderName::from_static(name);
    components.iter().any(|c| {
        matches!(c.kind(), MessageSignatureComponentKind::Header(n) if n == header_name)
            && c.has_trailer_parameter() == trailer
            && c.has_related_request_parameter() == related_request
    })
}

/// Fuzz raw `Signature-Input`, `Signature`, `Content-Digest`, and body verification.
pub fn check_raw_verification(data: &[u8]) {
    let mut sections = data.splitn(5, |byte| *byte == 0);
    let label_raw = sections.next().unwrap_or_default();
    let sig_input_raw = sections.next().unwrap_or_default();
    let sig_raw = sections.next().unwrap_or_default();
    let digest_raw = sections.next().unwrap_or_default();
    let body = sections.next().unwrap_or_default();

    let (label, sig_input_block, sig_block, digest_block, body) =
        if sig_raw.is_empty() && digest_raw.is_empty() && body.is_empty() {
            // Support newline-delimited human-readable seeds without NUL bytes.
            let mut lines = data.splitn(5, |byte| *byte == b'\n');
            let l1 = lines.next().unwrap_or_default();
            let l2 = lines.next().unwrap_or_default();
            let l3 = lines.next().unwrap_or_default();
            let l4 = lines.next().unwrap_or_default();
            let l5 = lines.next().unwrap_or_default();
            (
                std::str::from_utf8(l1).unwrap_or("sig1").trim(),
                l2,
                l3,
                l4,
                l5,
            )
        } else {
            (
                std::str::from_utf8(label_raw).unwrap_or("sig1").trim(),
                sig_input_raw,
                sig_raw,
                digest_raw,
                body,
            )
        };

    let mut req_headers = sample_headers(false, body, false);
    let mut resp_headers = sample_headers(true, body, false);
    let req_trailers = sample_trailers(false, body, false);
    let resp_trailers = sample_trailers(true, body, false);

    if !digest_block.is_empty()
        && let Ok(val) = HeaderValue::from_bytes(digest_block)
    {
        let cd_name = HeaderName::from_static(CONTENT_DIGEST);
        req_headers.insert(cd_name.clone(), val.clone());
        resp_headers.insert(cd_name, val);
    }

    let sig_input_name = HeaderName::from_static(SIGNATURE_INPUT);
    let sig_name = HeaderName::from_static(SIGNATURE);
    for line in sig_input_block.split(|b| *b == b'\n').take(4) {
        if !line.is_empty()
            && let Ok(val) = HeaderValue::from_bytes(line)
        {
            req_headers.append(sig_input_name.clone(), val.clone());
            resp_headers.append(sig_input_name.clone(), val);
        }
    }
    for line in sig_block.split(|b| *b == b'\n').take(4) {
        if !line.is_empty()
            && let Ok(val) = HeaderValue::from_bytes(line)
        {
            req_headers.append(sig_name.clone(), val.clone());
            resp_headers.append(sig_name.clone(), val);
        }
    }

    let method = Method::POST;
    let target_uri = Uri::from_static("https://example.com/items?a=1&foo=bar&empty=");
    let request_target = Uri::from_static("/items?a=1&foo=bar&empty=");
    let status = StatusCode::OK;

    let policy = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new()
            .validation_time(1_700_000_000)
            .clock_skew(60),
        false,
    );
    let strict_policy = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new()
            .validation_time(1_700_000_000)
            .max_age(300)
            .clock_skew(5)
            .require_created()
            .accepted_algorithm("hmac-sha256")
            .accepted_key_id("k1"),
        true,
    );

    let req_ctx =
        MessageSignatureRequestContext::new(&method, &target_uri, &request_target, &req_headers)
            .with_trailers(&req_trailers)
            .with_body(body);
    let resp_ctx = MessageSignatureResponseContext::new(status, &resp_headers)
        .with_trailers(&resp_trailers)
        .with_body(body);

    let reject_all = |_: MessageSignatureVerificationInput<'_>| Ok(false);
    let hmac_verifier = |input: MessageSignatureVerificationInput<'_>| verify_hmac(TEST_KEY, input);

    for p in [&policy, &strict_policy] {
        // A verifier returning Ok(false) must never result in Ok(()).
        assert!(
            p.verify_request(
                &req_headers,
                label,
                &method,
                &target_uri,
                &request_target,
                &reject_all
            )
            .is_err()
        );
        assert!(
            p.verify_request_context(req_ctx, label, &reject_all)
                .is_err()
        );
        assert!(p.verify_response(resp_ctx, label, &reject_all).is_err());
        assert!(
            p.verify_request_response(req_ctx, resp_ctx, label, &reject_all)
                .is_err()
        );

        let _ = p.verify_request_context(req_ctx, label, &hmac_verifier);
        let _ = p.verify_response(resp_ctx, label, &hmac_verifier);
        let _ = p.verify_request_response(req_ctx, resp_ctx, label, &hmac_verifier);
    }
}

/// Fuzz structured RFC 9421 signing, verification policies, and tamper detection.
pub fn check_structured_verification(spec: FuzzVerificationSpec) {
    let Ok(mut config) = MessageSignatureConfig::new(spec.label.clone()) else {
        return;
    };

    let components: Vec<MessageSignatureComponent> = spec
        .components
        .iter()
        .copied()
        .map(|c| make_component_for_kind(c, spec.kind))
        .collect();
    if covers_self_signature_header(&components) {
        return;
    }
    config = config.components_iter(components.clone());

    if let Some(created) = spec.created {
        config = config.created(created.min(MAX_STRUCTURED_FIELDS_INTEGER));
    }
    if let Some(expires) = spec.expires {
        config = config.expires(expires.min(MAX_STRUCTURED_FIELDS_INTEGER));
    }
    if let Some(ref nonce) = spec.nonce {
        config = config.nonce(nonce.clone());
    }
    if let Some(ref alg) = spec.algorithm {
        config = config.algorithm(alg.clone());
    }
    if let Some(ref key_id) = spec.key_id {
        config = config.key_id(key_id.clone());
    }
    if let Some(ref tag) = spec.tag {
        config = config.tag(tag.clone());
    }

    let method = Method::POST;
    let target_uri = Uri::from_static("https://example.com/items?a=1&foo=bar&empty=");
    let request_target = Uri::from_static("/items?a=1&foo=bar&empty=");
    let status = StatusCode::OK;

    let mut req_headers = sample_headers(false, &spec.request_body, spec.include_extra_digest_alg);
    let mut resp_headers = sample_headers(true, &spec.response_body, spec.include_extra_digest_alg);
    let req_trailers = sample_trailers(false, &spec.request_body, spec.include_extra_digest_alg);
    let resp_trailers = sample_trailers(true, &spec.response_body, spec.include_extra_digest_alg);

    let sibling_label = if spec.label == "other" {
        "other2"
    } else {
        "other"
    };
    if spec.include_sibling_signature
        && let Ok(sibling_cfg) = MessageSignatureConfig::new(sibling_label)
    {
        let sibling_cfg = sibling_cfg.component(match spec.kind {
            FuzzMessageKind::Request => MessageSignatureComponent::method(),
            FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => {
                MessageSignatureComponent::status()
            }
        });
        let signer = |base: &[u8]| Ok(hmac_sha256(TEST_KEY, base).to_vec());
        let signed = match spec.kind {
            FuzzMessageKind::Request => sibling_cfg.sign_request(
                &method,
                &target_uri,
                &request_target,
                &req_headers,
                &signer,
            ),
            FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => {
                sibling_cfg.sign_response(status, &resp_headers, &signer)
            }
        };
        if let Ok(hdrs) = signed {
            let target = match spec.kind {
                FuzzMessageKind::Request => &mut req_headers,
                FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => &mut resp_headers,
            };
            let _ = hdrs.insert_into(target);
        }
    }

    let req_tr_opt = spec.attach_trailers.then_some(&req_trailers);
    let resp_tr_opt = spec.attach_trailers.then_some(&resp_trailers);
    let req_body_opt = spec.attach_body.then_some(spec.request_body.as_slice());
    let resp_body_opt = spec.attach_body.then_some(spec.response_body.as_slice());

    let mut req_ctx =
        MessageSignatureRequestContext::new(&method, &target_uri, &request_target, &req_headers);
    if let Some(tr) = req_tr_opt {
        req_ctx = req_ctx.with_trailers(tr);
    }
    if let Some(body) = req_body_opt {
        req_ctx = req_ctx.with_body(body);
    }
    let mut resp_ctx = MessageSignatureResponseContext::new(status, &resp_headers);
    if let Some(tr) = resp_tr_opt {
        resp_ctx = resp_ctx.with_trailers(tr);
    }
    if let Some(body) = resp_body_opt {
        resp_ctx = resp_ctx.with_body(body);
    }

    let base_res = match spec.kind {
        FuzzMessageKind::Request => config.signature_base_for_request_context(req_ctx),
        FuzzMessageKind::Response => config.response_signature_base_for_context(resp_ctx),
        FuzzMessageKind::RequestResponse => {
            config.request_response_signature_base_for_context(req_ctx, resp_ctx)
        }
    };
    let Ok(base) = base_res else {
        return;
    };

    let sig_bytes = hmac_sha256(TEST_KEY, base.as_bytes()).to_vec();
    let Ok(sig_headers) = config.headers_from_signature(&sig_bytes) else {
        return;
    };

    match spec.kind {
        FuzzMessageKind::Request => {
            if sig_headers.insert_into(&mut req_headers).is_err() {
                return;
            }
        }
        FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => {
            if sig_headers.insert_into(&mut resp_headers).is_err() {
                return;
            }
        }
    }

    let effective_created = spec.created.map(|c| c.min(MAX_STRUCTURED_FIELDS_INTEGER));
    let effective_expires = spec.expires.map(|e| e.min(MAX_STRUCTURED_FIELDS_INTEGER));

    // 1. Permissive-matching policy that allows this exact signature.
    let mut allow_policy = MessageSignatureVerificationPolicy::new().clock_skew(spec.clock_skew);
    allow_policy = apply_structured_field_types(allow_policy, spec.use_iter_setters);
    if spec.use_iter_setters {
        allow_policy = allow_policy.required_components_iter(components.clone());
    } else {
        for c in &components {
            allow_policy = allow_policy.required_component(c.clone());
        }
    }
    if let Some(ref alg) = spec.algorithm {
        if spec.use_iter_setters {
            allow_policy = allow_policy.accepted_algorithms_iter([alg.as_str()]);
        } else {
            allow_policy = allow_policy.accepted_algorithm(alg.clone());
        }
    }
    if let Some(ref key_id) = spec.key_id {
        if spec.use_iter_setters {
            allow_policy = allow_policy.accepted_key_ids_iter([key_id.as_str()]);
        } else {
            allow_policy = allow_policy.accepted_key_id(key_id.clone());
        }
    }
    if let Some(created) = effective_created {
        allow_policy = allow_policy.require_created();
        let valid_now = match effective_expires {
            Some(expires) if expires < created => created,
            _ => created,
        };
        allow_policy = allow_policy.validation_time(valid_now).max_age(60);
    } else if let Some(expires) = effective_expires {
        allow_policy = allow_policy.validation_time(expires);
    }

    let timestamps_allow = match (effective_created, effective_expires) {
        (Some(created), Some(expires)) => created <= expires.saturating_add(spec.clock_skew),
        _ => true,
    };

    let bundle = VerifyBundle {
        kind: spec.kind,
        label: &spec.label,
        method: &method,
        target_uri: &target_uri,
        request_target: &request_target,
        req_headers: &req_headers,
        req_trailers: req_tr_opt,
        req_body: req_body_opt,
        status,
        resp_headers: &resp_headers,
        resp_trailers: resp_tr_opt,
        resp_body: resp_body_opt,
    };

    if timestamps_allow {
        // Round-trip via both policy.verify_* and parsed MessageSignature::verify_* must succeed.
        let res = bundle.verify(&allow_policy, TEST_KEY);
        assert!(
            res.is_ok(),
            "valid round-trip failed for {:?} label={:?}: {res:?}",
            spec.kind,
            spec.label
        );
        let parsed_res = bundle.verify_parsed(&allow_policy, TEST_KEY);
        assert!(
            parsed_res.is_ok(),
            "parsed round-trip failed for {:?} label={:?}: {parsed_res:?}",
            spec.kind,
            spec.label
        );

        // Wrong key must fail with VerificationFailed.
        let wrong_key_res = bundle.verify(&allow_policy, WRONG_KEY);
        assert_eq!(
            wrong_key_res
                .err()
                .and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::VerificationFailed)
        );

        // 2. Single-byte signature tamper MUST fail with VerificationFailed.
        let mut tampered_sig = sig_bytes.clone();
        tamper_single_byte(&mut tampered_sig);
        if let Ok(tampered_hdrs) = config.headers_from_signature(&tampered_sig) {
            let mut bad_req = req_headers.clone();
            let mut bad_resp = resp_headers.clone();
            let inserted = match spec.kind {
                FuzzMessageKind::Request => tampered_hdrs.insert_into(&mut bad_req).is_ok(),
                FuzzMessageKind::Response | FuzzMessageKind::RequestResponse => {
                    tampered_hdrs.insert_into(&mut bad_resp).is_ok()
                }
            };
            if inserted {
                let res = VerifyBundle {
                    req_headers: &bad_req,
                    resp_headers: &bad_resp,
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert_eq!(
                    res.err().and_then(|e| e.message_signature().cloned()),
                    Some(MessageSignatureError::VerificationFailed),
                    "single-byte signature tamper must fail verification"
                );
            }
        }

        // 3. Single-byte covered header tamper MUST fail verification.
        if matches!(spec.kind, FuzzMessageKind::Request)
            && covers_plain_header_for_context(&components, PLAIN_REQ_HEADER, false, false)
        {
            let mut bad_req = req_headers.clone();
            if flip_header_value_byte(&mut bad_req, HeaderName::from_static(PLAIN_REQ_HEADER)) {
                let res = VerifyBundle {
                    req_headers: &bad_req,
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert!(res.is_err(), "tampered covered request header must fail");
            }
        }
        if matches!(
            spec.kind,
            FuzzMessageKind::Response | FuzzMessageKind::RequestResponse
        ) && covers_plain_header_for_context(&components, PLAIN_RESP_HEADER, false, false)
        {
            let mut bad_resp = resp_headers.clone();
            if flip_header_value_byte(&mut bad_resp, HeaderName::from_static(PLAIN_RESP_HEADER)) {
                let res = VerifyBundle {
                    resp_headers: &bad_resp,
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert!(res.is_err(), "tampered covered response header must fail");
            }
        }
        if matches!(spec.kind, FuzzMessageKind::RequestResponse)
            && covers_plain_header_for_context(&components, PLAIN_REQ_HEADER, false, true)
        {
            let mut bad_req = req_headers.clone();
            if flip_header_value_byte(&mut bad_req, HeaderName::from_static(PLAIN_REQ_HEADER)) {
                let res = VerifyBundle {
                    req_headers: &bad_req,
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert!(res.is_err(), "tampered covered ;req header must fail");
            }
        }

        // 4. Single-byte covered trailer tamper MUST fail verification.
        if spec.attach_trailers {
            if matches!(spec.kind, FuzzMessageKind::Request)
                && covers_plain_header_for_context(&components, PLAIN_REQ_TRAILER, true, false)
            {
                let mut bad_tr = req_trailers.clone();
                if flip_header_value_byte(&mut bad_tr, HeaderName::from_static(PLAIN_REQ_TRAILER)) {
                    let res = VerifyBundle {
                        req_trailers: Some(&bad_tr),
                        ..bundle
                    }
                    .verify(&allow_policy, TEST_KEY);
                    assert!(res.is_err(), "tampered covered request trailer must fail");
                }
            }
            if matches!(
                spec.kind,
                FuzzMessageKind::Response | FuzzMessageKind::RequestResponse
            ) && covers_plain_header_for_context(&components, PLAIN_RESP_TRAILER, true, false)
            {
                let mut bad_tr = resp_trailers.clone();
                if flip_header_value_byte(&mut bad_tr, HeaderName::from_static(PLAIN_RESP_TRAILER))
                {
                    let res = VerifyBundle {
                        resp_trailers: Some(&bad_tr),
                        ..bundle
                    }
                    .verify(&allow_policy, TEST_KEY);
                    assert!(res.is_err(), "tampered covered response trailer must fail");
                }
            }
            if matches!(spec.kind, FuzzMessageKind::RequestResponse)
                && covers_plain_header_for_context(&components, PLAIN_REQ_TRAILER, true, true)
            {
                let mut bad_tr = req_trailers.clone();
                if flip_header_value_byte(&mut bad_tr, HeaderName::from_static(PLAIN_REQ_TRAILER)) {
                    let res = VerifyBundle {
                        req_trailers: Some(&bad_tr),
                        ..bundle
                    }
                    .verify(&allow_policy, TEST_KEY);
                    assert!(res.is_err(), "tampered covered ;tr;req trailer must fail");
                }
            }
        }

        // 5. Single-byte body tamper MUST fail when SHA-256 Content-Digest is covered.
        if spec.attach_body {
            let covers_req_cd = (matches!(spec.kind, FuzzMessageKind::Request)
                && (covers_sha256_cd_for_context(&components, spec.kind, false, false)
                    || (spec.attach_trailers
                        && covers_sha256_cd_for_context(&components, spec.kind, true, false))))
                || (matches!(spec.kind, FuzzMessageKind::RequestResponse)
                    && (covers_sha256_cd_for_context(&components, spec.kind, false, true)
                        || (spec.attach_trailers
                            && covers_sha256_cd_for_context(&components, spec.kind, true, true))));
            if covers_req_cd {
                let mut bad_body = spec.request_body.clone();
                tamper_single_byte(&mut bad_body);
                let res = VerifyBundle {
                    req_body: Some(&bad_body),
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert_eq!(
                    res.err().and_then(|e| e.message_signature().cloned()),
                    Some(MessageSignatureError::ContentDigestMismatch),
                    "tampered request body must fail Content-Digest verification"
                );
            }

            let covers_resp_cd =
                matches!(
                    spec.kind,
                    FuzzMessageKind::Response | FuzzMessageKind::RequestResponse
                ) && (covers_sha256_cd_for_context(&components, spec.kind, false, false)
                    || (spec.attach_trailers
                        && covers_sha256_cd_for_context(&components, spec.kind, true, false)));
            if covers_resp_cd {
                let mut bad_body = spec.response_body.clone();
                tamper_single_byte(&mut bad_body);
                let res = VerifyBundle {
                    resp_body: Some(&bad_body),
                    ..bundle
                }
                .verify(&allow_policy, TEST_KEY);
                assert_eq!(
                    res.err().and_then(|e| e.message_signature().cloned()),
                    Some(MessageSignatureError::ContentDigestMismatch),
                    "tampered response body must fail Content-Digest verification"
                );
            }
        }
    }

    // 6. Disallowed alg / keyid / missing required component MUST fail.
    let disallowed_alg = if spec.algorithm.as_deref() == Some("disallowed-alg") {
        "other-disallowed-alg"
    } else {
        "disallowed-alg"
    };
    let mut bad_alg_only = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new().accepted_algorithm(disallowed_alg),
        spec.use_iter_setters,
    );
    if let Some(created) = effective_created {
        bad_alg_only = bad_alg_only.validation_time(created);
    } else if let Some(expires) = effective_expires {
        bad_alg_only = bad_alg_only.validation_time(expires);
    }
    let alg_res = bundle.verify(&bad_alg_only, TEST_KEY);
    assert!(
        matches!(
            alg_res.err().and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::UnacceptableAlgorithm(_))
        ),
        "disallowed alg must fail"
    );

    let disallowed_key = if spec.key_id.as_deref() == Some("disallowed-key") {
        "other-disallowed-key"
    } else {
        "disallowed-key"
    };
    let mut bad_key_only = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new().accepted_key_id(disallowed_key),
        spec.use_iter_setters,
    );
    if let Some(created) = effective_created {
        bad_key_only = bad_key_only.validation_time(created);
    } else if let Some(expires) = effective_expires {
        bad_key_only = bad_key_only.validation_time(expires);
    }
    let key_res = bundle.verify(&bad_key_only, TEST_KEY);
    assert!(
        matches!(
            key_res.err().and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::UnknownKeyId(_))
        ),
        "disallowed keyid must fail"
    );

    let missing_comp = pick_missing_component(&components, spec.kind);
    let missing_req_policy = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new().required_component(missing_comp),
        spec.use_iter_setters,
    );
    let missing_res = bundle.verify(&missing_req_policy, TEST_KEY);
    assert!(
        matches!(
            missing_res
                .err()
                .and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::MissingRequiredComponent(_))
        ),
        "missing required component must fail"
    );

    // 7. Fuzzed timestamp policy checks.
    let mut fuzz_policy = apply_structured_field_types(
        MessageSignatureVerificationPolicy::new().clock_skew(spec.clock_skew),
        spec.use_iter_setters,
    );
    if let Some(now) = spec.validation_time {
        fuzz_policy = fuzz_policy.validation_time(now);
    }
    if let Some(max_age) = spec.max_age {
        fuzz_policy = fuzz_policy.max_age(max_age);
    }
    if spec.require_created {
        fuzz_policy = fuzz_policy.require_created();
    }
    let fuzz_ts_res = bundle.verify(&fuzz_policy, TEST_KEY);
    if spec.require_created && effective_created.is_none() {
        assert_eq!(
            fuzz_ts_res
                .err()
                .and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::MissingSignatureParameter("created")),
            "missing created under require_created must fail"
        );
    } else if spec.validation_time.is_none()
        && (spec.max_age.is_some() || effective_created.is_some() || effective_expires.is_some())
    {
        assert_eq!(
            fuzz_ts_res
                .err()
                .and_then(|e| e.message_signature().cloned()),
            Some(MessageSignatureError::MissingValidationTime),
            "timestamp policy without validation_time must fail"
        );
    } else if let Some(now) = spec.validation_time {
        if let Some(created) = effective_created {
            if created > now.saturating_add(spec.clock_skew) {
                assert_eq!(
                    fuzz_ts_res
                        .err()
                        .and_then(|e| e.message_signature().cloned()),
                    Some(MessageSignatureError::SignatureCreatedInFuture { created, now }),
                    "future created timestamp must fail"
                );
            } else if let Some(max_age) = spec.max_age {
                let latest = created
                    .saturating_add(max_age)
                    .saturating_add(spec.clock_skew);
                if now > latest {
                    assert_eq!(
                        fuzz_ts_res
                            .err()
                            .and_then(|e| e.message_signature().cloned()),
                        Some(MessageSignatureError::SignatureTooOld {
                            created,
                            now,
                            max_age,
                        }),
                        "created + max_age + clock_skew < validation_time must fail"
                    );
                }
            }
        } else if spec.max_age.is_some() {
            assert_eq!(
                fuzz_ts_res
                    .err()
                    .and_then(|e| e.message_signature().cloned()),
                Some(MessageSignatureError::MissingSignatureParameter("created")),
                "max_age without created must fail"
            );
        } else if let Some(expires) = effective_expires
            && now > expires.saturating_add(spec.clock_skew)
        {
            assert_eq!(
                fuzz_ts_res
                    .err()
                    .and_then(|e| e.message_signature().cloned()),
                Some(MessageSignatureError::SignatureExpired { expires, now }),
                "expired signature must fail"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn poll_ready_once<F: std::future::Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(output) => Some(output),
        std::task::Poll::Pending => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn build_automatic_signature(
    config: MessageSignatureConfig,
    mode: FuzzSignerMode,
) -> super::AutomaticMessageSignature {
    use std::sync::Arc;

    match mode {
        FuzzSignerMode::Sync => super::AutomaticMessageSignature::new(
            config,
            Arc::new(|base: &[u8]| Ok(hmac_sha256(TEST_KEY, base).to_vec())),
        ),
        FuzzSignerMode::AsyncSend => super::AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(|base: super::MessageSignatureBase| async move {
                Ok(hmac_sha256(TEST_KEY, base.as_bytes()).to_vec())
            }),
        ),
        FuzzSignerMode::AsyncLocal => super::AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(|base: super::MessageSignatureBase| async move {
                Ok(hmac_sha256(TEST_KEY, base.as_bytes()).to_vec())
            }),
        ),
    }
}

/// Fuzz `AutomaticMessageSignature` (`new`, `new_async_send`, `new_async_local`,
/// `covers_host`, `prepare_headers`, `forward_response_requirements`, and
/// response preparation).
#[cfg(not(target_arch = "wasm32"))]
pub fn check_automatic_message_signature(spec: FuzzAutomaticSpec) {
    use super::component::MessageSignatureComponentTarget;

    let Ok(mut config) = MessageSignatureConfig::new(spec.label.clone()) else {
        return;
    };
    let kind = if spec.response_mode {
        FuzzMessageKind::RequestResponse
    } else {
        FuzzMessageKind::Request
    };
    let components: Vec<MessageSignatureComponent> = spec
        .components
        .iter()
        .copied()
        .map(|c| make_component_for_kind(c, kind))
        .collect();
    config = config.components_iter(components.clone());
    if let Some(created) = spec.created {
        config = config.created(created.min(MAX_STRUCTURED_FIELDS_INTEGER));
    }
    if let Some(ref alg) = spec.algorithm {
        config = config.algorithm(alg.clone());
    }
    if let Some(ref key_id) = spec.key_id {
        config = config.key_id(key_id.clone());
    }

    let auto = build_automatic_signature(config.clone(), spec.signer_mode);

    // 1. Check covers_host() against exact specification.
    let expected_covers_host = components.iter().any(|c| {
        matches!(c.kind(), MessageSignatureComponentKind::Header(name) if name == HOST)
            && !c.has_trailer_parameter()
            && !c.has_related_request_parameter()
    });
    assert_eq!(
        auto.covers_host(),
        expected_covers_host,
        "covers_host() mismatch"
    );

    // 2. Check forward_response_requirements() against exact specification.
    let expected_reqs =
        (|| -> Result<super::automatic::ForwardResponseSignatureRequirements, ()> {
            if config.validate_components().is_err() {
                return Err(());
            }
            let mut reqs = super::automatic::ForwardResponseSignatureRequirements::default();
            for c in &components {
                if c.has_trailer_parameter() {
                    reqs.has_trailer_components = true;
                    continue;
                }
                if c.has_related_request_parameter() {
                    reqs.has_related_request_components = true;
                    if matches!(c.target(), MessageSignatureComponentTarget::Response) {
                        return Err(());
                    }
                    if matches!(
                        c.kind(),
                        MessageSignatureComponentKind::Scheme
                            | MessageSignatureComponentKind::Authority
                            | MessageSignatureComponentKind::TargetUri
                    ) {
                        reqs.requires_full_downstream_target_uri = true;
                    }
                } else if matches!(c.target(), MessageSignatureComponentTarget::Request) {
                    return Err(());
                }
            }
            Ok(reqs)
        })();
    match (auto.forward_response_requirements(), expected_reqs) {
        (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
        (Err(_), Err(_)) => {}
        (actual, expected) => {
            assert_eq!(
                actual.is_ok(),
                expected.is_ok(),
                "forward_response_requirements mismatch"
            );
        }
    }

    let method = Method::POST;
    let target_uri = Uri::from_static("https://example.com/items?a=1&foo=bar&empty=");
    let request_target = Uri::from_static("/items?a=1&foo=bar&empty=");
    let status = StatusCode::OK;
    let body = b"auto-body";

    let mut clean_req_headers = sample_headers(false, body, false);
    let mut clean_resp_headers = sample_headers(true, body, false);
    let mut req_headers = clean_req_headers.clone();
    let mut resp_headers = clean_resp_headers.clone();

    let sibling_label = if spec.label == "keep" {
        "keep2"
    } else {
        "keep"
    };
    let target_headers = if spec.response_mode {
        &mut resp_headers
    } else {
        &mut req_headers
    };
    let clean_target_headers = if spec.response_mode {
        &mut clean_resp_headers
    } else {
        &mut clean_req_headers
    };

    match spec.preexisting_state % 5 {
        1 => {
            // Pre-existing signature with the same label only.
            if let Ok(stale_cfg) = MessageSignatureConfig::new(spec.label.clone())
                && let Ok(stale) = stale_cfg
                    .component(if spec.response_mode {
                        MessageSignatureComponent::status()
                    } else {
                        MessageSignatureComponent::method()
                    })
                    .headers_from_signature(b"stale-signature")
            {
                let _ = stale.insert_into(target_headers);
            }
        }
        2 => {
            // Both sibling label and same label.
            if let Ok(keep_cfg) = MessageSignatureConfig::new(sibling_label)
                && let Ok(keep) = keep_cfg
                    .component(if spec.response_mode {
                        MessageSignatureComponent::status()
                    } else {
                        MessageSignatureComponent::method()
                    })
                    .headers_from_signature(b"keep-signature")
            {
                let _ = keep.clone().insert_into(target_headers);
                let _ = keep.insert_into(clean_target_headers);
            }
            if let Ok(stale_cfg) = MessageSignatureConfig::new(spec.label.clone())
                && let Ok(stale) = stale_cfg
                    .component(if spec.response_mode {
                        MessageSignatureComponent::status()
                    } else {
                        MessageSignatureComponent::method()
                    })
                    .headers_from_signature(b"stale-signature")
            {
                let _ = stale.insert_into(target_headers);
            }
        }
        3 => {
            target_headers.insert(
                HeaderName::from_static(SIGNATURE_INPUT),
                HeaderValue::from_static("not-a-valid-dict==="),
            );
        }
        4 => {
            target_headers.insert(
                HeaderName::from_static(SIGNATURE_INPUT),
                HeaderValue::from_static("other=(\"@method\")"),
            );
            target_headers.insert(
                HeaderName::from_static(SIGNATURE),
                HeaderValue::from_static("different=:AAAA:"),
            );
        }
        _ => {}
    }

    let prepared_res = if !spec.response_mode {
        auto.prepare_headers(&method, &target_uri, &request_target, &mut req_headers)
    } else if matches!(
        expected_reqs,
        Ok(super::automatic::ForwardResponseSignatureRequirements {
            has_related_request_components: true,
            ..
        })
    ) {
        auto.prepare_request_response_headers(
            &method,
            &target_uri,
            &request_target,
            &req_headers,
            status,
            &mut resp_headers,
        )
    } else {
        auto.prepare_response_headers(status, &mut resp_headers)
    };

    if matches!(spec.preexisting_state % 5, 3 | 4) {
        assert!(
            prepared_res.is_err(),
            "malformed/mismatched pre-existing signature headers must fail prepare"
        );
        return;
    }

    let Ok(prepared) = prepared_res else {
        return;
    };

    // Confirm pre-existing same-label signature was stripped before computing base,
    // while sibling label (when present) was preserved.
    let target_after = if spec.response_mode {
        &resp_headers
    } else {
        &req_headers
    };
    let existing_input = headers::existing_dictionary(target_after, SIGNATURE_INPUT);
    if let Ok(entries) = existing_input {
        assert!(
            entries.iter().all(|(lbl, _)| lbl != &spec.label),
            "prepare_* must remove pre-existing same-label entry from Signature-Input"
        );
        if spec.preexisting_state % 5 == 2 {
            assert!(
                entries.iter().any(|(lbl, _)| lbl == sibling_label),
                "prepare_* must preserve sibling signature labels"
            );
        }
    }
    let existing_sig = headers::existing_dictionary(target_after, SIGNATURE);
    if let Ok(entries) = existing_sig {
        assert!(
            entries.iter().all(|(lbl, _)| lbl != &spec.label),
            "prepare_* must remove pre-existing same-label entry from Signature"
        );
        if spec.preexisting_state % 5 == 2 {
            assert!(
                entries.iter().any(|(lbl, _)| lbl == sibling_label),
                "prepare_* must preserve sibling signature labels"
            );
        }
    }

    // Compute clean expected base and verify `prepared` signed identical bytes via send/local paths.
    let clean_base = if !spec.response_mode {
        config.signature_base(&method, &target_uri, &request_target, &clean_req_headers)
    } else if matches!(
        expected_reqs,
        Ok(super::automatic::ForwardResponseSignatureRequirements {
            has_related_request_components: true,
            ..
        })
    ) {
        config.request_response_signature_base(
            &method,
            &target_uri,
            &request_target,
            &clean_req_headers,
            status,
            &clean_resp_headers,
        )
    } else {
        config.response_signature_base(status, &clean_resp_headers)
    };
    let Ok(clean_base) = clean_base else {
        return;
    };

    let signed_headers_res = match spec.signer_mode {
        FuzzSignerMode::Sync | FuzzSignerMode::AsyncSend => {
            // Also exercise `sign_local()` on a cloned header set so every
            // match arm of `PreparedAutomaticMessageSignature::sign_local` runs.
            let prepared_for_local = if !spec.response_mode {
                auto.prepare_headers(
                    &method,
                    &target_uri,
                    &request_target,
                    &mut req_headers.clone(),
                )
            } else if matches!(
                expected_reqs,
                Ok(super::automatic::ForwardResponseSignatureRequirements {
                    has_related_request_components: true,
                    ..
                })
            ) {
                auto.prepare_request_response_headers(
                    &method,
                    &target_uri,
                    &request_target,
                    &req_headers,
                    status,
                    &mut resp_headers.clone(),
                )
            } else {
                auto.prepare_response_headers(status, &mut resp_headers.clone())
            };
            let send_res = poll_ready_once(prepared.sign_send());
            if let Ok(p_local) = prepared_for_local
                && let Some(Ok(local_hdrs)) = poll_ready_once(p_local.sign_local())
                && let Some(Ok(ref send_hdrs)) = send_res
            {
                assert_eq!(
                    &local_hdrs, send_hdrs,
                    "sign_local and sign_send must agree"
                );
            }
            send_res
        }
        FuzzSignerMode::AsyncLocal => {
            // Confirm sign_send rejects local async signer before running sign_local.
            let prepared_for_send = if !spec.response_mode {
                auto.prepare_headers(
                    &method,
                    &target_uri,
                    &request_target,
                    &mut req_headers.clone(),
                )
            } else if matches!(
                expected_reqs,
                Ok(super::automatic::ForwardResponseSignatureRequirements {
                    has_related_request_components: true,
                    ..
                })
            ) {
                auto.prepare_request_response_headers(
                    &method,
                    &target_uri,
                    &request_target,
                    &req_headers,
                    status,
                    &mut resp_headers.clone(),
                )
            } else {
                auto.prepare_response_headers(status, &mut resp_headers.clone())
            };
            if let Ok(p) = prepared_for_send {
                let send_err = poll_ready_once(p.sign_send());
                assert!(matches!(
                    send_err
                        .and_then(Result::err)
                        .and_then(|e| e.message_signature().cloned()),
                    Some(MessageSignatureError::Signer(_))
                ));
            }
            poll_ready_once(prepared.sign_local())
        }
    };

    let Some(Ok(signed_headers)) = signed_headers_res else {
        return;
    };
    let expected_sig = config.headers_from_signature(hmac_sha256(TEST_KEY, clean_base.as_bytes()));
    if let Ok(expected_sig) = expected_sig {
        assert_eq!(
            signed_headers, expected_sig,
            "prepare_* must match signature computed without pre-existing same-label entry"
        );
    }

    if covers_self_signature_header(&components) {
        // Inserting `signed_headers` mutates `Signature-Input`/`Signature`, so
        // self-covering those fields cannot round-trip after insertion.
        return;
    }

    // Insert signed headers and verify round-trip with policy.
    let mut final_headers = if spec.response_mode {
        resp_headers
    } else {
        req_headers
    };
    if signed_headers.insert_into(&mut final_headers).is_err() {
        return;
    }

    let mut policy = apply_structured_field_types(MessageSignatureVerificationPolicy::new(), false);
    if let Some(created) = spec.created {
        policy = policy.validation_time(created.min(MAX_STRUCTURED_FIELDS_INTEGER));
    }
    let verifier = |input: MessageSignatureVerificationInput<'_>| verify_hmac(TEST_KEY, input);
    let verify_res = if !spec.response_mode {
        policy.verify_request(
            &final_headers,
            &spec.label,
            &method,
            &target_uri,
            &request_target,
            &verifier,
        )
    } else if matches!(
        expected_reqs,
        Ok(super::automatic::ForwardResponseSignatureRequirements {
            has_related_request_components: true,
            ..
        })
    ) {
        let req_ctx = MessageSignatureRequestContext::new(
            &method,
            &target_uri,
            &request_target,
            &clean_req_headers,
        );
        let resp_ctx = MessageSignatureResponseContext::new(status, &final_headers);
        policy.verify_request_response(req_ctx, resp_ctx, &spec.label, &verifier)
    } else {
        let resp_ctx = MessageSignatureResponseContext::new(status, &final_headers);
        policy.verify_response(resp_ctx, &spec.label, &verifier)
    };
    assert!(
        verify_res.is_ok(),
        "automatic sign->verify round-trip failed: {verify_res:?}"
    );
}
