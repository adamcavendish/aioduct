use http::header::{HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};

use aioduct::__fuzz::digest_fields::CONTENT_DIGEST;
use aioduct::__fuzz::message_signatures::{SIGNATURE, SIGNATURE_INPUT};
use aioduct::message_signatures::{
    MessageSignatureComponent, MessageSignatureConfig, MessageSignatureError,
    MessageSignatureRequestContext, MessageSignatureResponseContext,
    MessageSignatureVerificationInput, MessageSignatureVerificationPolicy,
};

use crate::types::*;

/// Fuzz raw `Signature-Input`, `Signature`, `Content-Digest`, and body verification.
pub(crate) fn check_raw_verification(data: &[u8]) {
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
pub(crate) fn check_structured_verification(spec: FuzzVerificationSpec) {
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
