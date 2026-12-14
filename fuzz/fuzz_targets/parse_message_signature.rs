#![no_main]

use std::collections::HashSet;

use aioduct::message_signatures::{
    MessageSignature, MessageSignatureComponent, MessageSignatureConfig,
    MessageSignatureStructuredFieldType,
};
use arbitrary::Unstructured;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_GENERATED_SIGNATURES: usize = 3;
const MAX_COMPONENTS: usize = 6;
const MAX_STRUCTURED_FIELDS_INTEGER: u64 = 999_999_999_999_999;

const LABEL_START_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz*";
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_.-*";
const SF_STRING_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~ \"\\/:;=@()";
const QUERY_KEYS: &[&str] = &["a", "foo", "empty"];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_message_signature(data);
    fuzz_structured_message_signature(data);
});

fn fuzz_raw_message_signature(data: &[u8]) {
    let mut sections = data.splitn(3, |byte| *byte == 0);
    let first = sections.next().unwrap_or_default();
    let second = sections.next().unwrap_or_default();
    let third = sections.next().unwrap_or_default();

    let (label, sig_input_block, sig_block) = if sections.next().is_none() && third.is_empty() {
        // Two-part or single-part seed: split on `\n` so human-readable seeds
        // without NUL bytes can directly provide Signature-Input and Signature.
        let mut lines = data.splitn(3, |byte| *byte == b'\n');
        let l1 = lines.next().unwrap_or_default();
        let l2 = lines.next().unwrap_or_default();
        let l3 = lines.next().unwrap_or_default();
        if !l3.is_empty() {
            (std::str::from_utf8(l1).unwrap_or("sig1").trim(), l2, l3)
        } else {
            ("sig1", l1, l2)
        }
    } else {
        (std::str::from_utf8(first).unwrap_or("sig1"), second, third)
    };

    let mut headers = sample_request_headers();
    let sig_input_name = HeaderName::from_static("signature-input");
    let sig_name = HeaderName::from_static("signature");

    for line in sig_input_block.split(|byte| *byte == b'\n').take(6) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            headers.append(sig_input_name.clone(), value);
        }
    }
    for line in sig_block.split(|byte| *byte == b'\n').take(6) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            headers.append(sig_name.clone(), value);
        }
    }

    let target_uri = Uri::from_static("https://example.com/items?a=1&foo=bar&empty=");
    let request_target = Uri::from_static("/items?a=1&foo=bar&empty=");

    for candidate in [label, "sig1"] {
        if let Ok(parsed) = MessageSignature::from_headers(&headers, candidate) {
            assert_eq!(parsed.label(), candidate);
            let _ = parsed.signature_base(&Method::POST, &target_uri, &request_target, &headers);
            let _ = parsed.response_signature_base(StatusCode::OK, &headers);
            let _ = parsed.request_response_signature_base(
                &Method::POST,
                &target_uri,
                &request_target,
                &headers,
                StatusCode::OK,
                &headers,
            );
        }
    }
}

fn fuzz_structured_message_signature(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(sig_count) = u.int_in_range(1..=MAX_GENERATED_SIGNATURES) else {
        return;
    };

    let base_headers = sample_request_headers();
    let target_uri = Uri::from_static("https://example.com/items?a=1&foo=bar&empty=");
    let request_target = Uri::from_static("/items?a=1&foo=bar&empty=");

    let mut generated = Vec::with_capacity(sig_count);
    let mut used_labels = HashSet::new();

    for _ in 0..sig_count {
        let Ok(label) = gen_unique_label(&mut u, &mut used_labels) else {
            return;
        };
        let Ok(mut config) = MessageSignatureConfig::new(label) else {
            return;
        };

        let Ok(component_count) = u.int_in_range(0..=MAX_COMPONENTS) else {
            return;
        };
        for _ in 0..component_count {
            let Ok(component) = gen_request_component(&mut u) else {
                return;
            };
            config = config.component(component);
        }

        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(created) = u.int_in_range(0..=MAX_STRUCTURED_FIELDS_INTEGER)
        {
            config = config.created(created);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(expires) = u.int_in_range(0..=MAX_STRUCTURED_FIELDS_INTEGER)
        {
            config = config.expires(expires);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(nonce) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            config = config.nonce(nonce);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(alg) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            config = config.algorithm(alg);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(key_id) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            config = config.key_id(key_id);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(tag) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            config = config.tag(tag);
        }

        let Ok(sig_len) = u.int_in_range(0..=64) else {
            return;
        };
        let Ok(sig_bytes) = u.bytes(sig_len) else {
            return;
        };
        let sig_bytes = sig_bytes.to_vec();

        let Ok(expected_base) =
            config.signature_base(&Method::POST, &target_uri, &request_target, &base_headers)
        else {
            // Duplicate components in a single config are rejected by RFC 9421.
            continue;
        };
        let Ok(sig_headers) = config.headers_from_signature(&sig_bytes) else {
            continue;
        };
        generated.push((config, sig_bytes, expected_base, sig_headers));
    }

    if generated.is_empty() {
        return;
    }

    // 1. Merge all generated signatures via the public `insert_into` API.
    let mut merged_headers = base_headers.clone();
    for (_, _, _, sig_headers) in &generated {
        sig_headers
            .clone()
            .insert_into(&mut merged_headers)
            .expect("distinct valid MessageSignatureHeaders must merge cleanly");
    }

    // 2. Also construct an equivalent multi-line HeaderMap with separate
    //    `Signature-Input` and `Signature` header values per signature.
    let mut split_headers = base_headers.clone();
    let sig_input_name = HeaderName::from_static("signature-input");
    let sig_name = HeaderName::from_static("signature");
    for (_, _, _, sig_headers) in &generated {
        split_headers.append(sig_input_name.clone(), sig_headers.signature_input.clone());
        split_headers.append(sig_name.clone(), sig_headers.signature.clone());
    }

    for (config, expected_bytes, expected_base, _) in &generated {
        let parsed_merged = MessageSignature::from_headers(&merged_headers, config.label())
            .unwrap_or_else(|err| {
                panic!(
                    "merged MessageSignature failed to parse label {:?}: {err}",
                    config.label()
                )
            });
        let parsed_split = MessageSignature::from_headers(&split_headers, config.label())
            .unwrap_or_else(|err| {
                panic!(
                    "multi-header MessageSignature failed to parse label {:?}: {err}",
                    config.label()
                )
            });

        assert_eq!(parsed_split, parsed_merged);
        assert_eq!(parsed_merged.label(), config.label());
        assert_eq!(parsed_merged.params(), config.params());
        assert_eq!(parsed_merged.signature(), expected_bytes.as_slice());
        assert_eq!(parsed_merged.components().len(), config.components().len());

        let parsed_with_types = parsed_merged
            .with_structured_field_type(
                HeaderName::from_static("example-dict"),
                MessageSignatureStructuredFieldType::Dictionary,
            )
            .with_structured_field_type(
                HeaderName::from_static("example-list"),
                MessageSignatureStructuredFieldType::List,
            )
            .with_structured_field_type(
                HeaderName::from_static("example-item"),
                MessageSignatureStructuredFieldType::Item,
            );
        let rebuilt_base = parsed_with_types
            .signature_base(&Method::POST, &target_uri, &request_target, &merged_headers)
            .unwrap_or_else(|err| {
                panic!(
                    "rebuilt signature base failed for label {:?}: {err}",
                    config.label()
                )
            });
        assert_eq!(rebuilt_base, *expected_base);
    }
}

fn sample_request_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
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
    headers
}

fn gen_unique_label(
    u: &mut Unstructured<'_>,
    used: &mut HashSet<String>,
) -> arbitrary::Result<String> {
    let first_idx = u.int_in_range(0..=LABEL_START_ALPHABET.len() - 1)?;
    let tail = gen_string(u, LABEL_ALPHABET, 0..=10)?;
    let mut label = String::with_capacity(1 + tail.len());
    label.push(char::from(LABEL_START_ALPHABET[first_idx]));
    label.push_str(&tail);

    let mut suffix = 0usize;
    let base = label.clone();
    while !used.insert(label.clone()) {
        suffix += 1;
        label = format!("{base}-{suffix}");
    }
    Ok(label)
}

fn gen_request_component(u: &mut Unstructured<'_>) -> arbitrary::Result<MessageSignatureComponent> {
    let component = match u.int_in_range(0..=13)? {
        0 => MessageSignatureComponent::method(),
        1 => MessageSignatureComponent::scheme(),
        2 => MessageSignatureComponent::authority(),
        3 => MessageSignatureComponent::request_target(),
        4 => MessageSignatureComponent::target_uri(),
        5 => MessageSignatureComponent::path(),
        6 => MessageSignatureComponent::query(),
        7 => {
            let idx = u.int_in_range(0..=QUERY_KEYS.len() - 1)?;
            MessageSignatureComponent::query_param(QUERY_KEYS[idx])
                .unwrap_or_else(|_| MessageSignatureComponent::query())
        }
        8 => MessageSignatureComponent::header(HeaderName::from_static("content-type")),
        9 => MessageSignatureComponent::header(HeaderName::from_static("example-dict"))
            .structured_dictionary(),
        10 => {
            let key = match u.int_in_range(0..=2)? {
                0 => "a",
                1 => "b",
                _ => "c",
            };
            MessageSignatureComponent::header(HeaderName::from_static("example-dict"))
                .key(key)
                .unwrap_or_else(|_| {
                    MessageSignatureComponent::header(HeaderName::from_static("example-dict"))
                })
        }
        11 => MessageSignatureComponent::header(HeaderName::from_static("example-list"))
            .structured_list(),
        12 => MessageSignatureComponent::header(HeaderName::from_static("example-item"))
            .structured_item(),
        _ => {
            let mut h = MessageSignatureComponent::header(HeaderName::from_static("x-multi"));
            if u.arbitrary::<bool>()? {
                h = h.byte_sequence();
            }
            h
        }
    };
    Ok(component)
}

fn gen_string(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=alphabet.len() - 1)?;
        out.push(char::from(alphabet[idx]));
    }
    Ok(out)
}
