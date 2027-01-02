use http::header::{HOST, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};

use aioduct::__fuzz::message_signatures::{
    AutomaticMessageSignature, ForwardResponseSignatureRequirements, MessageSignatureComponentKind,
    MessageSignatureComponentTarget, SIGNATURE, SIGNATURE_INPUT,
    component_has_related_request_parameter, component_has_trailer_parameter, component_kind,
    component_target, config_validate_components, existing_dictionary,
};
use aioduct::message_signatures::{
    MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig, MessageSignatureError,
    MessageSignatureRequestContext, MessageSignatureResponseContext,
    MessageSignatureVerificationInput, MessageSignatureVerificationPolicy,
};

use crate::types::*;

fn poll_ready_once<F: std::future::Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(output) => Some(output),
        std::task::Poll::Pending => None,
    }
}

fn build_automatic_signature(
    config: MessageSignatureConfig,
    mode: FuzzSignerMode,
) -> AutomaticMessageSignature {
    use std::sync::Arc;

    match mode {
        FuzzSignerMode::Sync => AutomaticMessageSignature::new(
            config,
            Arc::new(|base: &[u8]| Ok(hmac_sha256(TEST_KEY, base).to_vec())),
        ),
        FuzzSignerMode::AsyncSend => AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(|base: MessageSignatureBase| async move {
                Ok(hmac_sha256(TEST_KEY, base.as_bytes()).to_vec())
            }),
        ),
        FuzzSignerMode::AsyncLocal => AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(|base: MessageSignatureBase| async move {
                Ok(hmac_sha256(TEST_KEY, base.as_bytes()).to_vec())
            }),
        ),
    }
}

/// Fuzz `AutomaticMessageSignature` (`new`, `new_async_send`, `new_async_local`,
/// `covers_host`, `prepare_headers`, `forward_response_requirements`, and
/// response preparation).
pub(crate) fn check_automatic_message_signature(spec: FuzzAutomaticSpec) {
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
        matches!(component_kind(c), MessageSignatureComponentKind::Header(name) if name == HOST)
            && !component_has_trailer_parameter(c)
            && !component_has_related_request_parameter(c)
    });
    assert_eq!(
        auto.covers_host(),
        expected_covers_host,
        "covers_host() mismatch"
    );

    // 2. Check forward_response_requirements() against exact specification.
    let expected_reqs = (|| -> Result<ForwardResponseSignatureRequirements, ()> {
        if config_validate_components(&config).is_err() {
            return Err(());
        }
        let mut reqs = ForwardResponseSignatureRequirements::default();
        for c in &components {
            if component_has_trailer_parameter(c) {
                reqs.has_trailer_components = true;
                continue;
            }
            if component_has_related_request_parameter(c) {
                reqs.has_related_request_components = true;
                if matches!(
                    component_target(c),
                    MessageSignatureComponentTarget::Response
                ) {
                    return Err(());
                }
                if matches!(
                    component_kind(c),
                    MessageSignatureComponentKind::Scheme
                        | MessageSignatureComponentKind::Authority
                        | MessageSignatureComponentKind::TargetUri
                ) {
                    reqs.requires_full_downstream_target_uri = true;
                }
            } else if matches!(
                component_target(c),
                MessageSignatureComponentTarget::Request
            ) {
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
        Ok(ForwardResponseSignatureRequirements {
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
    let existing_input = existing_dictionary(target_after, SIGNATURE_INPUT);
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
    let existing_sig = existing_dictionary(target_after, SIGNATURE);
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
        Ok(ForwardResponseSignatureRequirements {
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
                Ok(ForwardResponseSignatureRequirements {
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
                Ok(ForwardResponseSignatureRequirements {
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
        Ok(ForwardResponseSignatureRequirements {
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
