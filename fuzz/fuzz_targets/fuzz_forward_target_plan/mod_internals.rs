use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::__fuzz::digest_fields::{has_content_digest, verify_sha256_content_digest};
use aioduct::__fuzz::forward::{
    DeferredTe, ForwardDispatchPlan, ForwardH3Policy, FuzzFinalizerArgs, HeaderProtocol,
    InboundRequestTarget, ResponseHeaderPolicy, TrailerPolicy,
    apply_forward_response_content_digest, ensure_downstream_target_matches_request,
    finalize_forward_response, forward_builder_new, forward_content_digest_limit, h1_upgrade_offer,
    has_fresh_connection_required, is_forward_awaiting_handoff, is_h1_upgrade,
    new_trailer_sanitized_body, prepare_forward_response_related_request, prepare_forward_send,
    project_deferred_headers_for_signature, reject_response_finalization_for_tunnel_or_upgrade,
    response_from_box_send, response_has_no_content, restore_h1_te_trailers,
    sanitize_forward_response_body, semantic_inbound_request_target, semantic_inbound_target_uri,
    sign_final_forward_request_for_engine, validate_connect_authority,
    validate_final_request_headers, validate_forward_content_length,
    validate_h2_authority_and_host, validate_inbound_response_headers,
};
use aioduct::__fuzz::http_field::is_token;
use aioduct::__fuzz::message_signatures::AutomaticMessageSignature;
use aioduct::__fuzz::pool::ProtocolHint;
use aioduct::client::HttpEngineBuilder;
use aioduct::error::AioductError;
use aioduct::mode::SendMode;
use aioduct::observer::NoopObserver;
use aioduct::response::Response;
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue, TE, UPGRADE,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};

use crate::runtime_mock::*;

fn path_and_query_or_root(uri: &Uri) -> &str {
    uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
}

fn is_full_uri(uri: &Uri) -> bool {
    uri.scheme().is_some() && uri.authority().is_some()
}

// ── Track 1: forward/mod.rs internals ───────────────────────────────────────

/// Structured configuration for exercising `forward/mod.rs` internals.
#[derive(Clone, Debug)]
pub struct FuzzModSpec {
    pub method: Method,
    pub version: Version,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub upstream_raw: String,
    pub strip_prefix: Option<String>,
    pub preserve_host: bool,
    pub downstream_target_raw: Option<String>,
    pub use_h2c: bool,
    pub use_adaptive_h2c: bool,
    pub use_upgrade: bool,
    pub disable_observation: bool,
    pub without_message_signature: bool,
    pub has_timeouts: bool,
    pub response_status: StatusCode,
    pub response_version: Version,
    pub response_headers: HeaderMap,
    pub response_chunks: Vec<Bytes>,
    pub response_trailers: HeaderMap,
    pub digest_max_bytes: Option<usize>,
    pub response_sig_mode: Option<u8>,
    pub hook_mode: u8,
    pub use_read_timeout: bool,
    pub use_oneshot_body: bool,
    pub content_length_override: Option<String>,
    pub test_trailer_body_error_mode: u8,
    pub test_deferred_te_mode: u8,
}

/// Exercise `forward/mod.rs` helpers, `TrailerSanitizedBody`, `ForwardBuilder`,
/// `prepare_request`, `project_deferred_headers_for_signature`,
/// `sign_final_forward_request`, and `ForwardResponseFinalizer::finalize`.
pub fn check_forward_mod_internals(spec: FuzzModSpec) {
    let clock = ClockGuard::enter();

    // 1. Small pure helper checks in forward/mod.rs.
    let _ = is_h1_upgrade(&spec.headers);
    let _ = is_token(&spec.upstream_raw);
    let mut te_headers = spec.headers.clone();
    restore_h1_te_trailers(&mut te_headers);
    let _ = validate_final_request_headers(spec.version, &mut te_headers);
    let _ = is_forward_awaiting_handoff(&spec.method, spec.response_status);
    let _ = response_has_no_content(&spec.method, spec.response_status);
    let _ = path_and_query_or_root(&spec.uri);
    let _ = is_full_uri(&spec.uri);
    let _ = forward_content_digest_limit(
        spec.digest_max_bytes,
        &spec.response_headers,
        &spec.method,
        spec.response_status,
    );
    let _ = validate_h2_authority_and_host(&spec.uri, &spec.headers);
    if let Some(auth) = spec.uri.authority() {
        let _ = validate_connect_authority(auth);
    }

    // 2. TrailerSanitizedBody invariants: data, trailers, error preservation/chain,
    //    size_hint, is_end_stream.
    {
        let policy = TrailerPolicy::capture_request_for_version(&spec.headers, spec.version);
        policy.select_for_version(spec.version);
        let mut frames = VecDeque::new();
        for chunk in spec.response_chunks.iter().take(3) {
            frames.push_back(Ok(Frame::data(chunk.clone())));
        }
        frames.push_back(Ok(Frame::trailers(spec.response_trailers.clone())));
        match spec.test_trailer_body_error_mode % 3 {
            1 => frames.push_back(Err(TrailerBodyErr::Aioduct(AioductError::ReadTimeout))),
            2 => frames.push_back(Err(TrailerBodyErr::Foreign)),
            _ => {}
        }
        let mut hint = SizeHint::new();
        hint.set_lower(1);
        let expected_empty = frames.is_empty();
        let mut body = new_trailer_sanitized_body(
            ScriptedTrailerBody {
                frames,
                declared_hint: hint,
            },
            policy,
        );
        assert_eq!(body.size_hint().lower(), hint.lower());
        assert_eq!(body.is_end_stream(), expected_empty);

        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8 {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(err))) => {
                    if spec.test_trailer_body_error_mode % 3 == 1
                        && matches!(err, AioductError::ReadTimeout)
                    {
                        assert_eq!(err, AioductError::ReadTimeout);
                    }
                    if spec.test_trailer_body_error_mode % 3 == 2
                        && let AioductError::BodyStream { ref message } = err
                    {
                        assert!(message.contains("outer foreign error"));
                        assert!(message.contains("inner foreign cause"));
                    }
                    break;
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
    }

    // 3. validate_forward_content_length.
    {
        let mut cl_headers = spec.headers.clone();
        if let Some(raw) = &spec.content_length_override
            && let Ok(val) = HeaderValue::from_str(raw)
        {
            cl_headers.insert(CONTENT_LENGTH, val);
        }
        let mut hint = SizeHint::new();
        let exact = spec
            .response_chunks
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.len() as u64));
        hint.set_exact(exact);
        let _ = validate_forward_content_length(&mut cl_headers, hint);
    }

    // 4. Related-request preparation, semantic targets, and tunnel/upgrade rejection.
    {
        let mut req_builder = Request::builder()
            .method(spec.method.clone())
            .version(spec.version)
            .uri(spec.uri.clone());
        if let Some(h) = req_builder.headers_mut() {
            *h = spec.headers.clone();
        }
        if let Ok(req) = req_builder.body(()) {
            let (parts, ()) = req.into_parts();
            let _ = reject_response_finalization_for_tunnel_or_upgrade(&parts, spec.use_upgrade);
            if spec.method == Method::CONNECT {
                assert!(
                    reject_response_finalization_for_tunnel_or_upgrade(&parts, false).is_err(),
                    "CONNECT must reject automatic response finalization"
                );
            }
            if let Ok(inbound) = InboundRequestTarget::capture(&parts) {
                let _ = semantic_inbound_request_target(&parts, &inbound);
                let _ = semantic_inbound_target_uri(&parts, &inbound);
                if let Some(dt) = spec
                    .downstream_target_raw
                    .as_deref()
                    .and_then(|s| s.parse::<Uri>().ok())
                    && let Ok(rt) = semantic_inbound_request_target(&parts, &inbound)
                {
                    let _ = ensure_downstream_target_matches_request(&dt, &rt);
                }
            }
            if let Some(sig_mode) = spec.response_sig_mode
                && let Some(cfg) = deterministic_sig_config("resp", sig_mode)
            {
                let auto_sig =
                    AutomaticMessageSignature::new(cfg, Arc::new(DeterministicHmacSigner));
                let dt_uri = spec
                    .downstream_target_raw
                    .as_deref()
                    .and_then(|s| s.parse::<Uri>().ok());
                let _ = prepare_forward_response_related_request(
                    Some(&auto_sig),
                    dt_uri.as_ref(),
                    &parts,
                );
            }
            if let Some(trailer_cfg) = deterministic_trailer_sig_config("tr") {
                let auto_sig =
                    AutomaticMessageSignature::new(trailer_cfg, Arc::new(DeterministicHmacSigner));
                let res = prepare_forward_response_related_request(Some(&auto_sig), None, &parts);
                assert!(
                    matches!(res, Err(AioductError::Unsupported(_))),
                    "trailer component response signature must return Unsupported"
                );
            }
            let _ = prepare_forward_response_related_request(None, None, &parts);
        }
    }

    // 5. project_deferred_headers_for_signature & sign_final_forward_request.
    {
        let connector = ForwardStubConnector {
            plan: ForwardStubPlan {
                steps: VecDeque::new(),
                connect_fail: false,
            },
            chunk_limit: 64,
        };
        let mut engine_builder = HttpEngineBuilder::<
            FuzzPollRuntime,
            ForwardStubConnector,
            NoopObserver,
            SendMode,
        >::new(connector)
        .observer(ForwardFuzzObserver::default());
        if let Some(cfg) = deterministic_sig_config("req-sig", 0) {
            engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
        }
        if let Ok(engine) = engine_builder.build() {
            let mut req = Request::builder()
                .method(Method::GET)
                .uri("http://127.0.0.1:8080/hello")
                .header(HOST, "127.0.0.1:8080")
                .header(COOKIE, "a=1")
                .header(COOKIE, "b=2")
                .body(box_empty_send())
                .unwrap_or_else(|_| Request::new(box_empty_send()));
            let (mut parts, body) = req.into_parts();
            let inbound_target = InboundRequestTarget::capture(&parts);
            if let Ok(inbound_target) = inbound_target {
                let trailer_policy =
                    TrailerPolicy::capture_request_for_version(&parts.headers, Version::HTTP_11);
                let uri = parts.uri.clone();
                if let Ok(plan) = ForwardDispatchPlan::finalize(
                    &mut parts,
                    &uri,
                    &inbound_target,
                    &trailer_policy,
                    ProtocolHint::Auto,
                    false,
                    None,
                    false,
                    ForwardH3Policy::Disabled,
                    true,
                    None,
                    Version::HTTP_11,
                    &Method::GET,
                    true,
                    false,
                ) && plan.apply(&mut parts, true).is_ok()
                {
                    req = Request::from_parts(parts, body);
                    match spec.test_deferred_te_mode % 4 {
                        1 => {
                            req.extensions_mut().insert(DeferredTe::Trailers);
                        }
                        2 => {
                            req.extensions_mut().insert(DeferredTe::TrailersForH2OrH3);
                        }
                        3 => {
                            req.extensions_mut().insert(DeferredTe::InvalidForH2OrH3);
                        }
                        _ => {}
                    }
                    let _ = project_deferred_headers_for_signature(&mut req);
                    if matches!(spec.test_deferred_te_mode % 4, 1 | 2) {
                        assert_eq!(
                            req.headers().get(TE).and_then(|v| v.to_str().ok()),
                            Some("trailers")
                        );
                    }
                    let full_uri = Uri::from_static("http://127.0.0.1:8080/hello");
                    let _ = clock.drive(sign_final_forward_request_for_engine(
                        &engine, &full_uri, &mut req, false,
                    ));
                    let sign_res = clock.drive(sign_final_forward_request_for_engine(
                        &engine, &full_uri, &mut req, true,
                    ));
                    if let Some(Ok(())) = sign_res {
                        assert!(req.headers().contains_key("signature-input"));
                        assert!(req.headers().contains_key("signature"));
                    }
                }
            }
        }
    }

    // 6. ForwardBuilder setters, Debug, and prepare_request (SendMode + LocalMode).
    {
        let connector = ForwardStubConnector {
            plan: ForwardStubPlan {
                steps: VecDeque::new(),
                connect_fail: false,
            },
            chunk_limit: 64,
        };
        if let Ok(engine) =
            HttpEngineBuilder::<FuzzPollRuntime, ForwardStubConnector, NoopObserver, SendMode>::new(
                connector,
            )
            .observer(ForwardFuzzObserver::default())
            .build()
        {
            // Missing upstream must return InvalidUrl.
            let missing_res = prepare_forward_send(
                forward_builder_new(
                    &engine,
                    Request::new(EmptyBody::<std::convert::Infallible>::new()),
                ),
                ForwardH3Policy::Disabled,
            );
            assert!(matches!(missing_res, Err(AioductError::InvalidUrl(_))));

            // Exercise all ForwardBuilder setters & Debug.
            let mut req_builder = Request::builder()
                .method(spec.method.clone())
                .version(spec.version)
                .uri(spec.uri.clone());
            if let Some(h) = req_builder.headers_mut() {
                *h = spec.headers.clone();
            }
            if let Ok(req) = req_builder.body(OneShotSendBody {
                chunks: if spec.use_oneshot_body {
                    VecDeque::from([Bytes::from_static(b"hi")])
                } else {
                    VecDeque::new()
                },
                stalled: false,
                woken: false,
            }) {
                let mut fb = forward_builder_new(&engine, req).upstream(spec.upstream_raw.as_str());
                if let Some(prefix) = &spec.strip_prefix {
                    fb = fb.strip_prefix(prefix.clone());
                }
                if spec.preserve_host {
                    fb = fb.preserve_host();
                }
                if spec.has_timeouts {
                    fb = fb
                        .timeout(Duration::from_millis(50))
                        .connect_timeout(Duration::from_millis(20))
                        .first_byte_timeout(Duration::from_millis(25))
                        .write_timeout(Duration::from_millis(25))
                        .read_timeout(Duration::from_millis(25));
                }
                if spec.disable_observation {
                    fb = fb.disable_observation();
                } else {
                    fb = fb.observation_context(7);
                }
                if spec.without_message_signature {
                    fb = fb.without_message_signature();
                }
                if let Some(dt) = &spec.downstream_target_raw {
                    fb = fb.downstream_target_uri(dt.as_str());
                }
                if spec.use_h2c {
                    fb = fb.h2c();
                } else if spec.use_adaptive_h2c {
                    fb = fb.adaptive_h2c();
                }
                fb = fb
                    .header(
                        HeaderName::from_static("x-added"),
                        HeaderValue::from_static("1"),
                    )
                    .forward_header(HeaderName::from_static("x-keep"))
                    .remove_header(HeaderName::from_static("x-drop"));
                if let Some(max_bytes) = spec.digest_max_bytes {
                    fb = fb.response_content_digest(max_bytes);
                }
                if let Some(sig_mode) = spec.response_sig_mode
                    && let Some(cfg) = deterministic_sig_config("fwd-resp", sig_mode)
                {
                    fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
                }
                if spec.use_upgrade {
                    fb = fb.upgrade();
                }
                let dbg = format!("{fb:?}");
                assert!(dbg.contains("ForwardBuilder"));

                if let Ok(prepared) = prepare_forward_send(fb, ForwardH3Policy::Disabled) {
                    if spec.use_oneshot_body {
                        assert!(has_fresh_connection_required(prepared.request.extensions()));
                    }
                    // Also exercise ForwardResponseFinalizer::finalize directly!
                    let resp_body_bytes =
                        if response_has_no_content(&spec.method, spec.response_status) {
                            Bytes::new()
                        } else {
                            spec.response_chunks
                                .iter()
                                .fold(Vec::new(), |mut acc, c| {
                                    acc.extend_from_slice(c);
                                    acc
                                })
                                .into()
                        };
                    if let Some(resp) = response_from_box_send(
                        spec.response_status,
                        spec.response_version,
                        spec.response_headers.clone(),
                        box_full_send(resp_body_bytes),
                        prepared.full_uri.clone(),
                    ) {
                        let _ = clock.drive(prepared.finalize::<FuzzPollRuntime>(resp));
                    }
                }
            }
        }
    }

    // 7. Standalone ForwardResponseFinalizer::finalize, sanitize_forward_response_body,
    //    and apply_forward_response_content_digest matrix (101/200/204/205/304/HEAD).
    {
        let statuses = [
            StatusCode::SWITCHING_PROTOCOLS,
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::RESET_CONTENT,
            StatusCode::NOT_MODIFIED,
        ];
        let status = statuses[(spec.response_status.as_u16() as usize) % statuses.len()];
        let method = if spec.hook_mode % 6 == 5 {
            Method::HEAD
        } else {
            Method::GET
        };
        let mut resp_headers = spec.response_headers.clone();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            resp_headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            resp_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        }
        let payload = if spec.response_chunks.is_empty() {
            Bytes::from_static(b"hello-forward")
        } else {
            spec.response_chunks[0].clone()
        };
        let bodyless = response_has_no_content(&method, status);
        let body_bytes = if bodyless {
            Bytes::new()
        } else {
            payload.clone()
        };
        let read_timeout = spec.use_read_timeout.then(|| Duration::from_millis(50));

        // Direct sanitize_forward_response_body check.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(HOST, HeaderValue::from_static("downstream.test"));
        if status == StatusCode::SWITCHING_PROTOCOLS {
            req_headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            req_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        }
        let offer = h1_upgrade_offer(&req_headers);
        let policy = ResponseHeaderPolicy::new(HeaderProtocol::Http11, method.clone(), true, offer);
        let mut san_headers = resp_headers.clone();
        if let Ok(body_policy) = policy.sanitize(status, &mut san_headers, Some(Version::HTTP_11))
            && let Some(resp) = response_from_box_send(
                status,
                Version::HTTP_11,
                san_headers,
                box_full_send(body_bytes.clone()),
                Uri::from_static("http://127.0.0.1:8080/"),
            )
        {
            let _ = clock.drive(sanitize_forward_response_body::<FuzzPollRuntime, SendMode>(
                resp,
                body_policy,
                read_timeout,
            ));
        }

        // Direct apply_forward_response_content_digest check (preserve, bodyless, within, over).
        if let Some(limit) = spec.digest_max_bytes
            && let Some(resp) = response_from_box_send(
                status,
                Version::HTTP_11,
                resp_headers.clone(),
                box_full_send(body_bytes.clone()),
                Uri::from_static("http://127.0.0.1:8080/"),
            )
        {
            let had_digest = has_content_digest(resp.headers());
            let res = clock.drive(apply_forward_response_content_digest::<
                FuzzPollRuntime,
                SendMode,
            >(resp, Some(limit), &method, read_timeout));
            if let Some(Ok(ref out)) = res
                && !had_digest
                && !bodyless
            {
                assert!(
                    has_content_digest(out.headers()),
                    "synthesized Content-Digest missing for buffered 200 response"
                );
                assert!(
                    verify_sha256_content_digest(out.headers(), &body_bytes).is_ok(),
                    "synthesized Content-Digest failed verification"
                );
            } else if !had_digest && !bodyless && body_bytes.len() > limit {
                assert!(
                    matches!(res, Some(Err(_))),
                    "Content-Digest over max_bytes must return Err"
                );
            }
        }

        // ForwardResponseFinalizer::finalize with on_response hook & signing.
        type FuzzResponseHook = Box<dyn FnOnce(&mut Response) + Send + 'static>;
        let hook: Option<FuzzResponseHook> = match spec.hook_mode % 4 {
            1 => Some(Box::new(|r: &mut Response| {
                r.headers_mut().insert(
                    HeaderName::from_static("x-hook"),
                    HeaderValue::from_static("ok"),
                );
            })),
            2 => Some(Box::new(|r: &mut Response| {
                // Invalid status mutation across semantic classes.
                if let Ok(mut mutated) = http::Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(())
                {
                    std::mem::swap(r.headers_mut(), mutated.headers_mut());
                    *r.extensions_mut() = std::mem::take(mutated.extensions_mut());
                }
                r.headers_mut()
                    .insert(UPGRADE, HeaderValue::from_static("h2c"));
            })),
            _ => None,
        };
        let related = spec.response_sig_mode.and_then(|mode| {
            if mode % 5 >= 3 {
                Some((
                    method.clone(),
                    Uri::from_static("http://downstream.test/resource"),
                    Uri::from_static("/resource"),
                    req_headers.clone(),
                ))
            } else {
                None
            }
        });
        let sig = spec.response_sig_mode.and_then(|mode| {
            deterministic_sig_config("fin-resp", mode)
                .map(|cfg| AutomaticMessageSignature::new(cfg, Arc::new(DeterministicHmacSigner)))
        });
        let finalizer_args = FuzzFinalizerArgs {
            request_method: method.clone(),
            response_header_policy: policy,
            response_related_request: related,
            response_message_signature: sig,
            response_content_digest_max_bytes: spec.digest_max_bytes,
            on_response: hook,
            read_timeout,
        };
        if let Some(resp) = response_from_box_send(
            status,
            Version::HTTP_11,
            resp_headers.clone(),
            box_full_send(body_bytes),
            Uri::from_static("http://127.0.0.1:8080/"),
        ) {
            let mut probe_headers = resp_headers;
            let inbound_ok = validate_inbound_response_headers(
                Version::HTTP_11,
                &method,
                status,
                &mut probe_headers,
            )
            .is_ok();
            let res = clock.drive(finalize_forward_response::<FuzzPollRuntime>(
                finalizer_args,
                resp,
            ));
            if status == StatusCode::SWITCHING_PROTOCOLS
                && (spec.response_sig_mode.is_some() || spec.digest_max_bytes.is_some())
            {
                if inbound_ok {
                    assert!(
                        matches!(res, Some(Err(AioductError::Unsupported(_)))),
                        "101 with valid inbound headers and response finalization must return Unsupported"
                    );
                } else {
                    assert!(
                        matches!(res, Some(Err(_))),
                        "101 with invalid inbound headers and response finalization must return Err"
                    );
                }
            }
        }
    }

    clock.drain_tasks();
}
