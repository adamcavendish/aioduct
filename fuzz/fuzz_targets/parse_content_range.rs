#![no_main]

use aioduct::__fuzz::content_range::{from_response, is_multipart_byteranges, parse};
use aioduct::ContentRange;
use arbitrary::Unstructured;
use http::header::{CONTENT_RANGE, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, StatusCode};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_RAW_LINES: usize = 8;

const UNITS: &[(&str, bool)] = &[
    ("bytes", true),
    ("Bytes", true),
    ("BYTES", true),
    ("bYtEs", true),
    ("items", false),
    ("byte", false),
    ("chars", false),
    ("", false),
];
const OWS_SAMPLES: &[&str] = &["", " ", "\t", " \t "];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_content_range(data);
    fuzz_structured_content_range(data);
});

fn fuzz_raw_content_range(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Some(parsed) = parse(text)
    {
        assert_content_range_invariants(parsed, text);

        if let Ok(hv) = HeaderValue::from_str(text) {
            let mut single = HeaderMap::new();
            single.insert(CONTENT_RANGE, hv.clone());

            // Non-206/416 status codes must never return a ContentRange (RFC 9110 §14.4).
            for status in [
                StatusCode::OK,
                StatusCode::NOT_MODIFIED,
                StatusCode::NOT_FOUND,
            ] {
                assert_eq!(from_response(status, &single), None);
            }

            if parsed.is_unsatisfied() {
                assert_eq!(from_response(StatusCode::PARTIAL_CONTENT, &single), None);
                assert_eq!(
                    from_response(StatusCode::RANGE_NOT_SATISFIABLE, &single),
                    Some(parsed)
                );
            } else {
                assert_eq!(
                    from_response(StatusCode::PARTIAL_CONTENT, &single),
                    Some(parsed)
                );
                assert_eq!(
                    from_response(StatusCode::RANGE_NOT_SATISFIABLE, &single),
                    None
                );

                // RFC 9110 §15.3.7.2: multipart/byteranges 206 has no single Content-Range.
                for ct in [
                    "multipart/byteranges; boundary=sep",
                    "MULTIPART/X-BYTERANGES ; boundary=sep",
                ] {
                    let mut mp = single.clone();
                    mp.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
                    assert!(is_multipart_byteranges(&mp));
                    assert_eq!(from_response(StatusCode::PARTIAL_CONTENT, &mp), None);
                }
            }

            // Duplicate Content-Range headers must be rejected (RFC 9110 §5.3).
            let mut dup = single;
            dup.append(CONTENT_RANGE, hv);
            assert_eq!(from_response(StatusCode::PARTIAL_CONTENT, &dup), None);
            assert_eq!(from_response(StatusCode::RANGE_NOT_SATISFIABLE, &dup), None);
        }
    }

    // Exercise raw HeaderMap (including non-UTF-8 HeaderValues and arbitrary Content-Type).
    let mut sections = data.splitn(2, |byte| *byte == 0);
    let range_block = sections.next().unwrap_or_default();
    let ct_block = sections.next().unwrap_or_default();

    let mut headers = HeaderMap::new();
    for line in range_block.split(|byte| *byte == b'\n').take(MAX_RAW_LINES) {
        if let Ok(hv) = HeaderValue::from_bytes(line) {
            headers.append(CONTENT_RANGE, hv);
        }
    }
    for line in ct_block.split(|byte| *byte == b'\n').take(MAX_RAW_LINES) {
        if let Ok(hv) = HeaderValue::from_bytes(line) {
            headers.append(CONTENT_TYPE, hv);
        }
    }

    let multipart = is_multipart_byteranges(&headers);
    let r206 = from_response(StatusCode::PARTIAL_CONTENT, &headers);
    let r416 = from_response(StatusCode::RANGE_NOT_SATISFIABLE, &headers);
    assert_eq!(from_response(StatusCode::OK, &headers), None);

    if multipart {
        assert_eq!(r206, None, "multipart/byteranges 206 must return None");
    }
    if let Some(cr) = r206 {
        assert!(!cr.is_unsatisfied());
        assert_content_range_invariants(cr, "<206-response>");
    }
    if let Some(cr) = r416 {
        assert!(cr.is_unsatisfied());
        assert_content_range_invariants(cr, "<416-response>");
    }
    assert!(
        !(r206.is_some() && r416.is_some()),
        "a single HeaderMap cannot satisfy both 206 and 416 Content-Range"
    );
}

fn assert_content_range_invariants(cr: ContentRange, origin: &str) {
    if cr.is_unsatisfied() {
        assert_eq!(cr.byte_range(), None);
        assert_eq!(cr.byte_len(), None);
        assert!(
            cr.complete_length().is_some(),
            "unsatisfied ContentRange must have complete_length: {origin:?}"
        );
    } else {
        let (first, last) = cr
            .byte_range()
            .expect("satisfied ContentRange must have byte_range");
        assert!(
            first <= last,
            "inverted ContentRange bounds {first}-{last} from {origin:?}"
        );
        let expected_len = last.checked_sub(first).and_then(|diff| diff.checked_add(1));
        assert_eq!(cr.byte_len(), expected_len);
        if let Some(total) = cr.complete_length() {
            assert!(
                total > last,
                "complete_length {total} <= last {last} from {origin:?}"
            );
        }
    }

    let canonical = cr.to_string();
    assert!(
        canonical.starts_with("bytes "),
        "Display must emit canonical lowercase unit: {canonical:?}"
    );
    assert_eq!(
        parse(&canonical),
        Some(cr),
        "Display round-trip failed for {canonical:?} (from {origin:?})"
    );
}

fn fuzz_structured_content_range(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(first) = gen_edge_u64(&mut u) else {
        return;
    };
    let Ok(last) = gen_edge_u64(&mut u) else {
        return;
    };
    let Ok(total) = gen_edge_u64(&mut u) else {
        return;
    };
    let Ok(unit_idx) = u.int_in_range(0..=UNITS.len() - 1) else {
        return;
    };
    let (unit, unit_valid) = UNITS[unit_idx];
    let Ok(lead_ows) = choose_ows(&mut u) else {
        return;
    };
    let Ok(trail_ows) = choose_ows(&mut u) else {
        return;
    };

    // 1. Satisfied with complete length: `bytes first-last/total`.
    let with_total = format!("{lead_ows}{unit} {first}-{last}/{total}{trail_ows}");
    let parsed_total = parse(&with_total);
    if unit_valid && first <= last && total > last {
        let cr = parsed_total.unwrap_or_else(|| {
            panic!("valid Content-Range rejected: {with_total:?}");
        });
        assert_eq!(cr.byte_range(), Some((first, last)));
        assert_eq!(cr.complete_length(), Some(total));
        assert!(!cr.is_unsatisfied());
        assert_content_range_invariants(cr, &with_total);
    } else {
        assert_eq!(
            parsed_total, None,
            "invalid Content-Range accepted: {with_total:?}"
        );
    }

    // 2. Satisfied with unknown complete length: `bytes first-last/*`.
    let unknown_total = format!("{lead_ows}{unit} {first}-{last}/*{trail_ows}");
    let parsed_unknown = parse(&unknown_total);
    if unit_valid && first <= last {
        let cr = parsed_unknown.unwrap_or_else(|| {
            panic!("valid unknown-length Content-Range rejected: {unknown_total:?}");
        });
        assert_eq!(cr.byte_range(), Some((first, last)));
        assert_eq!(cr.complete_length(), None);
        assert!(!cr.is_unsatisfied());
        assert_content_range_invariants(cr, &unknown_total);
    } else {
        assert_eq!(
            parsed_unknown, None,
            "invalid unknown-length Content-Range accepted: {unknown_total:?}"
        );
    }

    // 3. Unsatisfied: `bytes */total`.
    let unsatisfied = format!("{lead_ows}{unit} */{total}{trail_ows}");
    let parsed_unsat = parse(&unsatisfied);
    if unit_valid {
        let cr = parsed_unsat.unwrap_or_else(|| {
            panic!("valid unsatisfied Content-Range rejected: {unsatisfied:?}");
        });
        assert_eq!(cr.byte_range(), None);
        assert_eq!(cr.byte_len(), None);
        assert_eq!(cr.complete_length(), Some(total));
        assert!(cr.is_unsatisfied());
        assert_content_range_invariants(cr, &unsatisfied);
    } else {
        assert_eq!(
            parsed_unsat, None,
            "invalid-unit unsatisfied Content-Range accepted: {unsatisfied:?}"
        );
    }

    // 4. Overflow, sign prefixes, inner whitespace, and `*/*` must always be rejected.
    let overflow_delta: u64 = u.arbitrary().unwrap_or(0);
    let overflow_val = u128::from(u64::MAX) + 1 + u128::from(overflow_delta);
    for invalid in [
        format!("{lead_ows}bytes */*{trail_ows}"),
        format!("bytes 0-1/{overflow_val}"),
        format!("bytes {overflow_val}-{overflow_val}/*"),
        format!("bytes */{overflow_val}"),
        format!("bytes +{first}-{last}/{total}"),
        format!("bytes {first}-+{last}/{total}"),
        format!("bytes {first}-{last}/+{total}"),
        format!("bytes  {first}-{last}/*"),
        format!("bytes {first} -{last}/*"),
        format!("bytes {first}-{last} /*"),
        format!("bytes {first}-{last}/{total}/0"),
    ] {
        assert_eq!(
            parse(&invalid),
            None,
            "malformed Content-Range `{invalid}` must be rejected"
        );
    }
}

fn gen_edge_u64(u: &mut Unstructured<'_>) -> arbitrary::Result<u64> {
    match u.int_in_range(0u8..=6)? {
        0 => Ok(0),
        1 => Ok(1),
        2 => Ok(u64::MAX - 1),
        3 => Ok(u64::MAX),
        4 => Ok(u.int_in_range(0u64..=1024)?),
        _ => u.arbitrary(),
    }
}

fn choose_ows(u: &mut Unstructured<'_>) -> arbitrary::Result<&'static str> {
    let idx = u.int_in_range(0..=OWS_SAMPLES.len() - 1)?;
    Ok(OWS_SAMPLES[idx])
}
