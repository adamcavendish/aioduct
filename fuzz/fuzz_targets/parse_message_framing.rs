#![no_main]

use aioduct::__fuzz::message_framing::{
    check_body_length_validator, connection_close, known_h1_content_length,
    normalize_content_length, parse_content_length, response_content_length,
    validate_response_content_length,
};
use arbitrary::Unstructured;
use http::header::{CONNECTION, CONTENT_LENGTH, HeaderValue, TRANSFER_ENCODING};
use http::{HeaderMap, Method, StatusCode, Version};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

const VERSIONS: [Version; 5] = [
    Version::HTTP_09,
    Version::HTTP_10,
    Version::HTTP_11,
    Version::HTTP_2,
    Version::HTTP_3,
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_framing(data);
    fuzz_structured_framing(data);
});

fn fuzz_raw_framing(data: &[u8]) {
    let mut single = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_bytes(data) {
        single.append(CONTENT_LENGTH, val.clone());
        single.append(CONNECTION, val);
    }
    exercise_headers(&single);

    let mut multi = HeaderMap::new();
    for (idx, line) in data.split(|&b| b == b'\n').take(12).enumerate() {
        let Ok(val) = HeaderValue::from_bytes(line) else {
            continue;
        };
        match idx % 3 {
            0 => {
                multi.append(CONTENT_LENGTH, val);
            }
            1 => {
                multi.append(CONNECTION, val);
            }
            _ => {
                multi.append(TRANSFER_ENCODING, val);
            }
        }
    }
    exercise_headers(&multi);
}

fn exercise_headers(headers: &HeaderMap) {
    let parsed = parse_content_length(headers, "fuzz");

    let mut normalized = headers.clone();
    let norm_res = normalize_content_length(&mut normalized, "fuzz");
    assert_eq!(parsed.is_ok(), norm_res.is_ok());
    if let (Ok(p), Ok(n)) = (&parsed, &norm_res) {
        assert_eq!(p, n);
        if let Some(len) = *n {
            assert_eq!(normalized.get_all(CONTENT_LENGTH).iter().count(), 1);
            assert_eq!(normalized[CONTENT_LENGTH], len.to_string().as_str());
            // Idempotent re-normalization.
            assert_eq!(
                normalize_content_length(&mut normalized, "fuzz").ok(),
                Some(Some(len))
            );
        }
    }

    let has_te = headers.contains_key(TRANSFER_ENCODING);
    let has_cl = headers.contains_key(CONTENT_LENGTH);
    if has_te {
        assert_eq!(known_h1_content_length(headers), None);
        assert_eq!(response_content_length(headers), None);
        // RFC 9112 §6.1: HTTP/1.0 with Transfer-Encoding must always close.
        assert!(connection_close(Version::HTTP_10, headers));
        if has_cl {
            // RFC 9112 §6.3 #3: TE + CL must close on every HTTP version.
            for version in VERSIONS {
                assert!(
                    connection_close(version, headers),
                    "TE+CL failed to force close on {version:?}"
                );
            }
        }
    } else {
        let expected_len = parsed.as_ref().ok().copied().flatten();
        assert_eq!(known_h1_content_length(headers), expected_len);
        assert_eq!(response_content_length(headers), expected_len);
    }

    // HTTP/0.9 is never persistent.
    assert!(connection_close(Version::HTTP_09, headers));

    // RFC 9112 §6.3 #2: 2xx response to CONNECT ignores and strips CL & TE even if invalid.
    for status in [StatusCode::OK, StatusCode::NO_CONTENT] {
        let mut connect_headers = headers.clone();
        let res = validate_response_content_length(
            &Method::CONNECT,
            status,
            &mut connect_headers,
            "fuzz",
        );
        assert_eq!(res.ok(), Some(None));
        assert!(!connect_headers.contains_key(CONTENT_LENGTH));
        assert!(!connect_headers.contains_key(TRANSFER_ENCODING));
    }

    // 1xx and 204 must reject any valid Content-Length; 205 must reject non-zero Content-Length.
    if let Ok(Some(len)) = parsed {
        for status in [StatusCode::CONTINUE, StatusCode::NO_CONTENT] {
            let mut h = headers.clone();
            assert!(
                validate_response_content_length(&Method::GET, status, &mut h, "fuzz").is_err(),
                "{status} accepted Content-Length {len}"
            );
        }
        let mut h205 = headers.clone();
        let res205 = validate_response_content_length(
            &Method::GET,
            StatusCode::RESET_CONTENT,
            &mut h205,
            "fuzz",
        );
        assert_eq!(res205.is_ok(), len == 0);
    }
}

fn fuzz_structured_framing(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(length) = u.arbitrary::<u64>() else {
        return;
    };
    let Ok(header_count) = u.int_in_range(1usize..=4) else {
        return;
    };

    // Build identical Content-Length values across multiple headers and comma lists
    // with leading zeros and OWS.
    let mut identical = HeaderMap::new();
    for _ in 0..header_count {
        let Ok(items_in_line) = u.int_in_range(1usize..=3) else {
            return;
        };
        let mut items = Vec::with_capacity(items_in_line);
        for _ in 0..items_in_line {
            let zeros = u.int_in_range(0usize..=4).unwrap_or(0);
            let pad_l = if u.arbitrary::<bool>().unwrap_or(false) {
                " \t"
            } else {
                ""
            };
            let pad_r = if u.arbitrary::<bool>().unwrap_or(false) {
                "\t "
            } else {
                ""
            };
            items.push(format!("{pad_l}{}{length}{pad_r}", "0".repeat(zeros)));
        }
        let val = HeaderValue::from_str(&items.join(",")).expect("valid CL");
        identical.append(CONTENT_LENGTH, val);
    }

    assert_eq!(
        parse_content_length(&identical, "struct").ok(),
        Some(Some(length))
    );
    assert_eq!(known_h1_content_length(&identical), Some(length));
    assert_eq!(response_content_length(&identical), Some(length));

    let mut normalized = identical.clone();
    assert_eq!(
        normalize_content_length(&mut normalized, "struct").ok(),
        Some(Some(length))
    );
    assert_eq!(normalized.get_all(CONTENT_LENGTH).iter().count(), 1);
    assert_eq!(normalized[CONTENT_LENGTH], length.to_string().as_str());

    // Conflicting Content-Length (both multi-header and comma-separated) must fail.
    let other = length.wrapping_add(1);
    let mut conflict_multi = identical.clone();
    conflict_multi.append(
        CONTENT_LENGTH,
        HeaderValue::from_str(&other.to_string()).expect("valid CL"),
    );
    assert!(parse_content_length(&conflict_multi, "conflict").is_err());
    assert_eq!(known_h1_content_length(&conflict_multi), None);
    assert_eq!(response_content_length(&conflict_multi), None);

    let mut conflict_comma = HeaderMap::new();
    conflict_comma.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&format!("{length}, {other}")).expect("valid CL"),
    );
    assert!(parse_content_length(&conflict_comma, "conflict").is_err());

    // Empty comma elements, signs, and u64::MAX + 1 must fail.
    for bad in [
        format!("{length},"),
        format!(",{length}"),
        format!("{length},,{length}"),
        format!("+{length}"),
        format!("-{length}"),
        "18446744073709551616".to_owned(),
    ] {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from_str(&bad).expect("ASCII"));
        assert!(
            parse_content_length(&h, "bad").is_err(),
            "malformed Content-Length accepted: {bad:?}"
        );
    }

    // Connection option truth table (RFC 9112 §6.1, §6.3, §9.3).
    let Ok(has_close) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_keep_alive) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_te) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_cl) = u.arbitrary::<bool>() else {
        return;
    };

    let mut tokens: Vec<&str> = vec!["", "x-close", "close-now", "keep-alive-timeout"];
    if has_keep_alive {
        tokens.push(if u.arbitrary::<bool>().unwrap_or(false) {
            " \tKEEP-ALIVE\t "
        } else {
            "keep-alive"
        });
    }
    if has_close {
        tokens.push(if u.arbitrary::<bool>().unwrap_or(false) {
            "\tClOsE "
        } else {
            "close"
        });
    }
    let rot = u.int_in_range(0usize..=tokens.len() - 1).unwrap_or(0);
    tokens.rotate_left(rot);

    let mut conn_headers = HeaderMap::new();
    conn_headers.append(
        CONNECTION,
        HeaderValue::from_str(&tokens.join(",")).expect("valid Connection"),
    );
    if has_te {
        conn_headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }
    if has_cl {
        conn_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("42"));
    }

    assert!(connection_close(Version::HTTP_09, &conn_headers));
    let expected_10_close = has_te || has_close || !has_keep_alive;
    assert_eq!(
        connection_close(Version::HTTP_10, &conn_headers),
        expected_10_close,
        "HTTP/1.0 connection_close mismatch"
    );
    let expected_11_close = (has_te && has_cl) || has_close;
    assert_eq!(
        connection_close(Version::HTTP_11, &conn_headers),
        expected_11_close,
        "HTTP/1.1 connection_close mismatch"
    );

    // Exercise BodyLengthValidator with structured chunk sizes.
    let Ok(chunk_count) = u.int_in_range(0usize..=8) else {
        return;
    };
    let mut chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let Ok(sz) = u.int_in_range(0usize..=1024) else {
            return;
        };
        chunks.push(sz);
    }
    let sum: u64 = chunks.iter().map(|&c| c as u64).sum();
    for expected_len in [
        None,
        Some(sum),
        Some(sum.saturating_add(1)),
        sum.checked_sub(1),
    ] {
        let res = check_body_length_validator(expected_len, &chunks);
        assert!(res.is_ok(), "BodyLengthValidator invariant failed: {res:?}");
    }
}
