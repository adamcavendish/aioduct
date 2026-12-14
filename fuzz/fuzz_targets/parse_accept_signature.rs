#![no_main]

use std::collections::HashSet;

use aioduct::message_signatures::{
    AcceptSignature, AcceptSignatureEntry, AcceptSignatureFulfillment, MessageSignatureComponent,
};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_GENERATED_ENTRIES: usize = 4;
const MAX_COMPONENTS: usize = 6;
const LABEL_START_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz*";
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_.-*";
const SF_STRING_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~ \"\\/:;=@()";
const KEY_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_.-*";
const QUERY_NAME_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~ %=&+";

const HEADER_NAMES: &[&str] = &[
    "content-digest",
    "cache-control",
    "content-type",
    "example-dict",
    "x-custom",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_accept_signature(data);
    fuzz_structured_accept_signature(data);
});

fn fuzz_raw_accept_signature(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(parsed) = AcceptSignature::parse(text)
    {
        assert_round_trip(&parsed, text);
        exercise_fulfillment(&parsed);
    }

    let mut multi = HeaderMap::new();
    let header_name = HeaderName::from_static("accept-signature");
    for line in data.split(|byte| *byte == b'\n').take(8) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(header_name.clone(), value);
        }
    }
    if let Ok(parsed) = AcceptSignature::from_headers(&multi) {
        assert_round_trip(&parsed, "<multi-header>");
        exercise_fulfillment(&parsed);
    }
}

fn assert_round_trip(parsed: &AcceptSignature, origin: &str) {
    let header_value = parsed
        .header_value()
        .expect("parsed Accept-Signature must serialize back to a valid HeaderValue");
    let serialized = header_value
        .to_str()
        .expect("serialized Accept-Signature must be ASCII");
    let reparsed = AcceptSignature::parse(serialized).unwrap_or_else(|err| {
        panic!("serialized Accept-Signature failed to re-parse ({err}): {serialized:?} (from {origin:?})")
    });
    assert_eq!(
        reparsed, *parsed,
        "Accept-Signature round-trip mismatch for {serialized:?}"
    );

    let mut headers = HeaderMap::new();
    parsed
        .insert_into(&mut headers)
        .expect("parsed Accept-Signature must insert cleanly into HeaderMap");
    let from_headers = AcceptSignature::from_headers(&headers).unwrap_or_else(|err| {
        panic!("inserted Accept-Signature failed to parse from HeaderMap ({err}): {serialized:?}")
    });
    assert_eq!(from_headers, *parsed);
}

fn exercise_fulfillment(parsed: &AcceptSignature) {
    let _ = parsed.validate_request_target();
    let _ = parsed.validate_response_target();
    let _ = parsed.validate_request_response_target();

    let fulfillment = AcceptSignatureFulfillment::new()
        .created(1_700_000_000)
        .expires(1_700_003_600);
    let _ = parsed.request_signature_configs(&fulfillment);
    let _ = parsed.response_signature_configs(&fulfillment);
    let _ = parsed.request_response_signature_configs(&fulfillment);
}

fn fuzz_structured_accept_signature(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(entry_count) = u.int_in_range(1..=MAX_GENERATED_ENTRIES) else {
        return;
    };

    let mut accept = AcceptSignature::new();
    let mut single_entries = Vec::with_capacity(entry_count);
    let mut used_labels = HashSet::new();

    for _ in 0..entry_count {
        let Ok(label) = gen_unique_label(&mut u, &mut used_labels) else {
            return;
        };
        let Ok(mut entry) = AcceptSignatureEntry::new(label.clone()) else {
            return;
        };

        let Ok(component_count) = u.int_in_range(0..=MAX_COMPONENTS) else {
            return;
        };
        for _ in 0..component_count {
            let Ok(component) = gen_component(&mut u) else {
                return;
            };
            entry = entry.component(component);
        }

        if u.arbitrary::<bool>().unwrap_or(false) {
            entry = entry.created();
        }
        if u.arbitrary::<bool>().unwrap_or(false) {
            entry = entry.expires();
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(nonce) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            entry = entry.nonce(nonce);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(alg) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            entry = entry.algorithm(alg);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(key_id) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            entry = entry.key_id(key_id);
        }
        if u.arbitrary::<bool>().unwrap_or(false)
            && let Ok(tag) = gen_string(&mut u, SF_STRING_ALPHABET, 0..=20)
        {
            entry = entry.tag(tag);
        }

        single_entries.push(AcceptSignature::new().entry(entry.clone()));
        accept = accept.entry(entry);
    }

    let Ok(combined_value) = accept.header_value() else {
        // Duplicate component identifiers or invalid parameter combinations are
        // rejected at serialization time.
        return;
    };
    let combined_str = combined_value
        .to_str()
        .expect("serialized Accept-Signature must be ASCII");
    let parsed_single = AcceptSignature::parse(combined_str).unwrap_or_else(|err| {
        panic!("generated Accept-Signature failed to parse ({err}): {combined_str:?}")
    });

    assert_eq!(parsed_single.entries().len(), accept.entries().len());
    for (actual, expected) in parsed_single.entries().iter().zip(accept.entries()) {
        assert_eq!(actual.label(), expected.label());
        assert_eq!(actual.params(), expected.params());
        assert_eq!(actual.components().len(), expected.components().len());
    }

    // RFC 9651 §4.2: splitting Dictionary members across multiple header lines
    // must produce the same parsed Accept-Signature as a single combined field.
    let header_name = HeaderName::from_static("accept-signature");
    let mut multi_headers = HeaderMap::new();
    for single in &single_entries {
        let hv = single
            .header_value()
            .expect("entry belonging to valid Accept-Signature must serialize");
        multi_headers.append(header_name.clone(), hv);
    }
    let parsed_multi = AcceptSignature::from_headers(&multi_headers).unwrap_or_else(|err| {
        panic!("multi-header Accept-Signature failed to parse ({err}): {combined_str:?}")
    });
    assert_eq!(parsed_multi, parsed_single);

    // Verify fulfillment succeeds whenever target validation passes and
    // requested `created`/`expires` parameters are supplied.
    let fulfillment = AcceptSignatureFulfillment::new()
        .created(1_700_000_000)
        .expires(1_700_003_600);
    if parsed_single.validate_request_target().is_ok() {
        let configs = parsed_single
            .request_signature_configs(&fulfillment)
            .expect("valid request Accept-Signature must fulfill with timestamps");
        assert_eq!(configs.len(), parsed_single.entries().len());
    }
    if parsed_single.validate_response_target().is_ok() {
        let configs = parsed_single
            .response_signature_configs(&fulfillment)
            .expect("valid response Accept-Signature must fulfill with timestamps");
        assert_eq!(configs.len(), parsed_single.entries().len());
    }
    if parsed_single.validate_request_response_target().is_ok() {
        let configs = parsed_single
            .request_response_signature_configs(&fulfillment)
            .expect("valid request-response Accept-Signature must fulfill with timestamps");
        assert_eq!(configs.len(), parsed_single.entries().len());
    }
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

fn gen_component(u: &mut Unstructured<'_>) -> arbitrary::Result<MessageSignatureComponent> {
    let mut component = match u.int_in_range(0..=11)? {
        0 => MessageSignatureComponent::method(),
        1 => MessageSignatureComponent::scheme(),
        2 => MessageSignatureComponent::authority(),
        3 => MessageSignatureComponent::request_target(),
        4 => MessageSignatureComponent::target_uri(),
        5 => MessageSignatureComponent::path(),
        6 => MessageSignatureComponent::query(),
        7 => {
            let name = gen_string(u, QUERY_NAME_ALPHABET, 1..=12)?;
            MessageSignatureComponent::query_param(name)
                .unwrap_or_else(|_| MessageSignatureComponent::query())
        }
        8 => MessageSignatureComponent::status(),
        _ => {
            let idx = u.int_in_range(0..=HEADER_NAMES.len() - 1)?;
            let name = HeaderName::from_static(HEADER_NAMES[idx]);
            let mut header_component = MessageSignatureComponent::header(name);
            match u.int_in_range(0..=4)? {
                0 => {}
                1 => header_component = header_component.structured_dictionary(),
                2 => {
                    let key = gen_string(u, KEY_ALPHABET, 1..=8)?;
                    if let Ok(with_key) = header_component.clone().key(key) {
                        header_component = with_key;
                    }
                }
                3 => header_component = header_component.byte_sequence(),
                _ => header_component = header_component.trailer(),
            }
            header_component
        }
    };

    if u.arbitrary::<bool>()? {
        component = component.related_request();
    }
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
