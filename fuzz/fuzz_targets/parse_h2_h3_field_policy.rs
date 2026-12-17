#![no_main]

use aioduct::__fuzz::h2_h3_field_policy::{
    CONNECTION_SPECIFIC_FIELDS, FORBIDDEN_REQUEST_TRAILER_FIELDS, FORBIDDEN_TRAILER_FIELDS,
    FuzzFieldDirection, FuzzFieldProtocol, has_only_te_trailers, is_forbidden_trailer_field,
    is_valid_h2_h3_field_name, is_valid_h2_h3_field_value, validate_headers,
    validate_headers_for_version, validate_trailers,
};
use arbitrary::Unstructured;
use http::header::{HeaderName, HeaderValue, TE};
use http::{HeaderMap, StatusCode, Version};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

const SAMPLE_ALLOWED_NAMES: &[&str] = &[
    "x-custom",
    "x-trace-id",
    "grpc-status",
    "grpc-message",
    "content-digest",
    "repr-digest",
    "x-signature",
];

const SAMPLE_STATUSES: &[Option<StatusCode>] = &[
    None,
    Some(StatusCode::CONTINUE),
    Some(StatusCode::SWITCHING_PROTOCOLS),
    Some(StatusCode::EARLY_HINTS),
    Some(StatusCode::OK),
    Some(StatusCode::NO_CONTENT),
    Some(StatusCode::PARTIAL_CONTENT),
    Some(StatusCode::NOT_MODIFIED),
    Some(StatusCode::NOT_FOUND),
    Some(StatusCode::INTERNAL_SERVER_ERROR),
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_primitives(data);
    fuzz_structured_headers_and_trailers(data);
});

fn fuzz_raw_primitives(data: &[u8]) {
    // Differential oracle for RFC 9113 §8.2.1 field name rules.
    let expected_name = !data.is_empty()
        && data
            .iter()
            .all(|&b| !matches!(b, 0x00..=0x20 | 0x41..=0x5a | 0x7f..=0xff | b':'));
    assert_eq!(
        is_valid_h2_h3_field_name(data),
        expected_name,
        "field name validator diverged from RFC 9113 §8.2.1"
    );

    // Differential oracle for RFC 9113 §8.2.1 field value character rules.
    let expected_value = !data.iter().any(|&b| matches!(b, 0x00 | 0x0a | 0x0d));
    assert_eq!(
        is_valid_h2_h3_field_value(data),
        expected_value,
        "field value validator diverged from RFC 9113 §8.2.1"
    );

    if let Ok(val) = HeaderValue::from_bytes(data) {
        let _ = has_only_te_trailers(std::iter::once(&val));
        let mut map = HeaderMap::new();
        map.insert(TE, val.clone());
        verify_map_invariants(&map, Some(StatusCode::OK));

        let mut custom = HeaderMap::new();
        custom.insert(HeaderName::from_static("x-fuzz"), val);
        verify_map_invariants(&custom, Some(StatusCode::NO_CONTENT));
    }

    if let Ok(name) = HeaderName::from_bytes(data) {
        let req_forbidden = is_forbidden_trailer_field(FuzzFieldDirection::Request, &name);
        let resp_forbidden = is_forbidden_trailer_field(FuzzFieldDirection::Response, &name);
        if resp_forbidden {
            assert!(
                req_forbidden,
                "every forbidden response trailer must also be forbidden in request trailers: {name}"
            );
        }
    }
}

fn fuzz_structured_headers_and_trailers(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(count) = u.int_in_range(0..=16usize) else {
        return;
    };
    let mut headers = HeaderMap::new();

    for _ in 0..count {
        let Ok(kind) = u.int_in_range(0..=6u8) else {
            break;
        };
        let name = match kind {
            0 => {
                let Ok(idx) = u.int_in_range(0..=SAMPLE_ALLOWED_NAMES.len() - 1) else {
                    break;
                };
                HeaderName::from_static(SAMPLE_ALLOWED_NAMES[idx])
            }
            1 => {
                let Ok(idx) = u.int_in_range(0..=CONNECTION_SPECIFIC_FIELDS.len() - 1) else {
                    break;
                };
                HeaderName::from_static(CONNECTION_SPECIFIC_FIELDS[idx])
            }
            2 => TE,
            3 => {
                let Ok(idx) = u.int_in_range(0..=FORBIDDEN_TRAILER_FIELDS.len() - 1) else {
                    break;
                };
                HeaderName::from_static(FORBIDDEN_TRAILER_FIELDS[idx])
            }
            4 => {
                let Ok(idx) = u.int_in_range(0..=FORBIDDEN_REQUEST_TRAILER_FIELDS.len() - 1) else {
                    break;
                };
                HeaderName::from_static(FORBIDDEN_REQUEST_TRAILER_FIELDS[idx])
            }
            5 => HeaderName::from_static("x-fuzz-bin"),
            _ => {
                let Ok(len) = u.int_in_range(1..=16usize) else {
                    break;
                };
                let Ok(raw) = u.bytes(len) else {
                    break;
                };
                let Ok(name) = HeaderName::from_bytes(raw) else {
                    continue;
                };
                name
            }
        };

        let Ok(val_kind) = u.int_in_range(0..=7u8) else {
            break;
        };
        let val = match val_kind {
            0 => HeaderValue::from_static("trailers"),
            1 => HeaderValue::from_static("Trailers, trailers"),
            2 => HeaderValue::from_static("trailers, gzip"),
            3 => HeaderValue::from_static(" trailers"),
            4 => HeaderValue::from_static("trailers\t"),
            5 => HeaderValue::from_static("trailers, "),
            6 => HeaderValue::from_static(""),
            _ => {
                let Ok(len) = u.int_in_range(0..=48usize) else {
                    break;
                };
                let Ok(raw) = u.bytes(len) else {
                    break;
                };
                let Ok(val) = HeaderValue::from_bytes(raw) else {
                    continue;
                };
                val
            }
        };

        headers.append(name, val);
    }

    let status_idx = u.int_in_range(0..=SAMPLE_STATUSES.len() - 1).unwrap_or(0);
    verify_map_invariants(&headers, SAMPLE_STATUSES[status_idx]);
}

fn verify_map_invariants(map: &HeaderMap, status: Option<StatusCode>) {
    let has_invalid_field = map.iter().any(|(name, value)| {
        let bytes = value.as_bytes();
        !is_valid_h2_h3_field_name(name.as_str().as_bytes())
            || !is_valid_h2_h3_field_value(bytes)
            || matches!(bytes.first(), Some(b' ' | b'\t'))
            || matches!(bytes.last(), Some(b' ' | b'\t'))
    });

    let has_conn_specific = map.keys().any(|name| {
        CONNECTION_SPECIFIC_FIELDS
            .iter()
            .any(|field| name.as_str().eq_ignore_ascii_case(field))
    });

    let te_values: Vec<&HeaderValue> = map.get_all(TE).iter().collect();
    let expected_te_only_trailers = te_values.iter().all(|v| {
        let parts: Vec<&[u8]> = v.as_bytes().split(|&b| b == b',').map(trim_ows).collect();
        !parts.is_empty()
            && parts
                .iter()
                .all(|tok| !tok.is_empty() && tok.eq_ignore_ascii_case(b"trailers"))
    });
    assert_eq!(
        has_only_te_trailers(te_values.iter().copied()),
        expected_te_only_trailers,
        "has_only_te_trailers oracle mismatch"
    );

    for direction in [FuzzFieldDirection::Request, FuzzFieldDirection::Response] {
        // HTTP/1.1 is out of scope for H2H3FieldPolicy::for_version.
        assert!(validate_headers_for_version(Version::HTTP_11, direction, map).is_none());

        let h2_headers = validate_headers(FuzzFieldProtocol::Http2, direction, map);
        let h3_headers = validate_headers(FuzzFieldProtocol::Http3, direction, map);
        assert_eq!(
            h2_headers.is_ok(),
            h3_headers.is_ok(),
            "HTTP/2 and HTTP/3 header policy must agree"
        );
        assert_eq!(
            validate_headers_for_version(Version::HTTP_2, direction, map)
                .expect("HTTP/2 policy")
                .is_ok(),
            h2_headers.is_ok()
        );
        assert_eq!(
            validate_headers_for_version(Version::HTTP_3, direction, map)
                .expect("HTTP/3 policy")
                .is_ok(),
            h3_headers.is_ok()
        );

        let te_allowed = te_values.is_empty()
            || (direction == FuzzFieldDirection::Request && expected_te_only_trailers);
        let expected_headers_ok = !has_invalid_field && !has_conn_specific && te_allowed;
        assert_eq!(
            h2_headers.is_ok(),
            expected_headers_ok,
            "header validation oracle mismatch for direction={direction:?}"
        );

        let h2_trailers = validate_trailers(FuzzFieldProtocol::Http2, direction, status, map);
        let h3_trailers = validate_trailers(FuzzFieldProtocol::Http3, direction, status, map);
        assert_eq!(
            h2_trailers.is_ok(),
            h3_trailers.is_ok(),
            "HTTP/2 and HTTP/3 trailer policy must agree"
        );

        let forbidden_status = direction == FuzzFieldDirection::Response
            && status.is_some_and(|s| {
                s.is_informational()
                    || matches!(s, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
            });
        let has_forbidden_trailer = map
            .keys()
            .any(|name| is_forbidden_trailer_field(direction, name));
        let expected_trailers_ok =
            !has_invalid_field && !forbidden_status && !has_conn_specific && !has_forbidden_trailer;
        assert_eq!(
            h2_trailers.is_ok(),
            expected_trailers_ok,
            "trailer validation oracle mismatch for direction={direction:?} status={status:?}"
        );
    }
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}
