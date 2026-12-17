#![no_main]

use aioduct::__fuzz::doh_response::{
    DOH_MEDIA_TYPE, MAX_DOH_RESPONSE_BYTES, append_bounded_dns_chunk, finalize_doh_reply,
    is_dns_message_content_type, parse_http_age_secs, validate_doh_content_encoding,
    validate_doh_content_length, validate_doh_response_head,
};
use arbitrary::Unstructured;
use http::header::{
    AGE, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, SET_COOKIE,
};
use http::{HeaderMap, StatusCode};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const OWS_SAMPLES: &[&str] = &["", " ", "\t", " \t "];
const VALID_PARAM_NAMES: &[&str] = &["charset", "Charset", "profile", "x-ext", "v1"];
const VALID_TOKEN_VALUES: &[&str] = &["binary", "utf-8", "1", "a.b-c_d"];
const FORBIDDEN_CTLS: &[char] = &[
    '\0', '\x01', '\x08', '\n', '\x0b', '\x0c', '\r', '\x1f', '\x7f',
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_doh_response(data);
    fuzz_structured_doh_response(data);
});

fn is_forbidden_ctl(ch: char) -> bool {
    ch.is_ascii_control() && ch != '\t'
}

fn quote_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn fuzz_raw_doh_response(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    // 1. Direct Content-Type validator invariants.
    if is_dns_message_content_type(&text) {
        let trimmed = text.trim_matches([' ', '\t']);
        let essence = trimmed
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        assert!(
            essence.eq_ignore_ascii_case(DOH_MEDIA_TYPE),
            "accepted non-DoH essence: {text:?}"
        );
        assert!(
            !text.chars().any(is_forbidden_ctl),
            "is_dns_message_content_type accepted forbidden CTL: {text:?}"
        );
    }

    // 2. Arbitrary status + header map response head validation.
    let status = data
        .first()
        .map(|&b| {
            let code = 100u16 + (u16::from(b) % 500);
            StatusCode::from_u16(code).unwrap_or(StatusCode::OK)
        })
        .unwrap_or(StatusCode::OK);

    let mut headers = HeaderMap::new();
    for line in data.split(|&b| b == b'\n').take(16) {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let raw_val = line[colon + 1..]
                .strip_prefix(b" ")
                .unwrap_or(&line[colon + 1..]);
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(raw_name),
                HeaderValue::from_bytes(raw_val),
            ) {
                headers.append(name, val);
            }
        } else if let Ok(val) = HeaderValue::from_bytes(line) {
            headers.append(CONTENT_TYPE, val);
        }
    }

    let age = parse_http_age_secs(&headers);
    let head_res = validate_doh_response_head(status, &headers);
    if status != StatusCode::OK {
        assert!(
            matches!(head_res, Err((Some(code), _)) if code == status.as_u16()),
            "non-200 status {status} must be rejected with status preserved: {head_res:?}"
        );
    } else if let Ok(parsed_age) = head_res {
        assert_eq!(parsed_age, age);
        assert_eq!(
            headers.get_all(CONTENT_TYPE).iter().count(),
            1,
            "duplicate Content-Type must be rejected"
        );
        assert!(validate_doh_content_encoding(status, &headers).is_ok());
        assert!(validate_doh_content_length(status, &headers).is_ok());
    }

    // 3. Raw chunk accumulation never exceeds MAX_DOH_RESPONSE_BYTES.
    let mut wire = Vec::new();
    for chunk in data.chunks(17) {
        let prev_len = wire.len();
        match append_bounded_dns_chunk(&mut wire, chunk) {
            Ok(()) => {
                assert_eq!(wire.len(), prev_len + chunk.len());
                assert!(wire.len() <= MAX_DOH_RESPONSE_BYTES);
            }
            Err(_) => {
                assert_eq!(wire.len(), prev_len);
                break;
            }
        }
    }
    let reply = finalize_doh_reply(wire.clone(), age);
    if wire.is_empty() {
        assert!(reply.is_err());
    } else {
        let (pkt, parsed_age) = reply.expect("non-empty bounded wire must finalize");
        assert_eq!(pkt, wire);
        assert_eq!(parsed_age, age);
    }
}

fn fuzz_structured_doh_response(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. Valid 200 OK DoH head with randomized casing, OWS, parameters, identity CE, CL, Age, Set-Cookie.
    let Ok(ows_l) = choose(&mut u, OWS_SAMPLES) else {
        return;
    };
    let Ok(ows_r) = choose(&mut u, OWS_SAMPLES) else {
        return;
    };
    let mut ct = format!("{ows_l}{}{ows_r}", randomize_case(&mut u, DOH_MEDIA_TYPE));
    let param_count = u.int_in_range(0usize..=4).unwrap_or(0);
    for _ in 0..param_count {
        let Ok(pre) = choose(&mut u, OWS_SAMPLES) else {
            return;
        };
        let Ok(post) = choose(&mut u, OWS_SAMPLES) else {
            return;
        };
        if u.arbitrary::<bool>().unwrap_or(false) {
            // RFC 9110 §5.6.6 empty parameter.
            ct.push_str(&format!("{pre};{post}"));
            continue;
        }
        let Ok(name) = choose(&mut u, VALID_PARAM_NAMES) else {
            return;
        };
        if u.arbitrary::<bool>().unwrap_or(false) {
            let Ok(clean) = gen_quoted_safe_ascii(&mut u, 16) else {
                return;
            };
            ct.push_str(&format!("{pre};{post}{name}={}", quote_escape(&clean)));
        } else {
            let Ok(tok) = choose(&mut u, VALID_TOKEN_VALUES) else {
                return;
            };
            ct.push_str(&format!("{pre};{post}{name}={tok}"));
        }
    }

    assert!(
        is_dns_message_content_type(&ct),
        "valid structured DoH Content-Type rejected: {ct:?}"
    );

    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&ct) {
        headers.insert(CONTENT_TYPE, hv);
    } else {
        return;
    }

    // Optional identity Content-Encoding (single or list).
    if u.arbitrary::<bool>().unwrap_or(false) {
        let ce = match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => "identity",
            1 => "IDENTITY",
            2 => " \tidentity\t , identity ",
            _ => ", , identity , ",
        };
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static(ce));
    }

    // Optional valid Content-Length in 1..=65535 (single or identical duplicates).
    let cl_val = u
        .int_in_range(1u64..=MAX_DOH_RESPONSE_BYTES as u64)
        .unwrap_or(12);
    match u.int_in_range(0u8..=2).unwrap_or(0) {
        0 => {}
        1 => {
            if let Ok(hv) = HeaderValue::from_str(&format!(" {cl_val} ")) {
                headers.insert(CONTENT_LENGTH, hv);
            }
        }
        _ => {
            if let Ok(hv) = HeaderValue::from_str(&format!("{cl_val}, \t{cl_val}")) {
                headers.insert(CONTENT_LENGTH, hv);
            }
        }
    }

    // Age header oracle (including u64 overflow clamping and list first-member precedence).
    let expected_age: u32 = match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => 0,
        1 => {
            let secs = u.arbitrary::<u32>().unwrap_or(42);
            headers.insert(
                AGE,
                HeaderValue::from_str(&format!(" \t{secs}\t ")).unwrap(),
            );
            secs
        }
        2 => {
            let first = u.arbitrary::<u32>().unwrap_or(15);
            let second = u.arbitrary::<u32>().unwrap_or(99);
            headers.insert(
                AGE,
                HeaderValue::from_str(&format!("{first}, {second}")).unwrap(),
            );
            first
        }
        3 => {
            headers.insert(AGE, HeaderValue::from_static("99999999999999999999999999"));
            u32::MAX
        }
        _ => {
            headers.insert(AGE, HeaderValue::from_static("not-a-number, 45"));
            0
        }
    };

    // RFC 8484 §8.2: Set-Cookie must be ignored, never fail validation.
    headers.insert(SET_COOKIE, HeaderValue::from_static("sid=secret; Secure"));

    let parsed_age = validate_doh_response_head(StatusCode::OK, &headers)
        .expect("valid structured DoH response head must succeed");
    assert_eq!(parsed_age, expected_age);

    // 2. Malformed Content-Type, Content-Encoding, and Content-Length variants must reject.
    let ctl = FORBIDDEN_CTLS[u.int_in_range(0..=FORBIDDEN_CTLS.len() - 1).unwrap_or(0)];
    let bad_ct_variants = [
        "application / dns-message".to_owned(),
        "application/dns-message; bare".to_owned(),
        "application/dns-message; a = 1".to_owned(),
        "application/dns-message; a= 1".to_owned(),
        "application/dns-message; a=\"unclosed".to_owned(),
        format!("application/dns-message; a=\"bad{ctl}\""),
        format!("application/dns-message; a=\"bad\\{ctl}\""),
        "application/dns-message, text/plain".to_owned(),
        "\u{00A0}application/dns-message".to_owned(),
    ];
    for bad in &bad_ct_variants {
        assert!(
            !is_dns_message_content_type(bad),
            "malformed DoH Content-Type must be rejected: {bad:?}"
        );
    }

    // Non-OWS UTF-8 NBSP in Content-Encoding, Content-Length, and Age.
    let mut bad_ce = HeaderMap::new();
    bad_ce.insert(CONTENT_TYPE, HeaderValue::from_static(DOH_MEDIA_TYPE));
    bad_ce.insert(
        CONTENT_ENCODING,
        HeaderValue::from_bytes("\u{00A0}identity".as_bytes()).unwrap(),
    );
    assert!(validate_doh_response_head(StatusCode::OK, &bad_ce).is_err());

    let mut bad_cl = HeaderMap::new();
    bad_cl.insert(CONTENT_TYPE, HeaderValue::from_static(DOH_MEDIA_TYPE));
    bad_cl.insert(
        CONTENT_LENGTH,
        HeaderValue::from_bytes("\u{00A0}48".as_bytes()).unwrap(),
    );
    assert!(validate_doh_response_head(StatusCode::OK, &bad_cl).is_err());

    let mut bad_age = HeaderMap::new();
    bad_age.insert(
        AGE,
        HeaderValue::from_bytes("\u{00A0}120".as_bytes()).unwrap(),
    );
    assert_eq!(parse_http_age_secs(&bad_age), 0);

    // 3. Exact 65,535-byte cap invariant under arbitrary split.
    let split_at = u
        .int_in_range(0usize..=MAX_DOH_RESPONSE_BYTES)
        .unwrap_or(1024);
    let mut wire = Vec::with_capacity(MAX_DOH_RESPONSE_BYTES);
    append_bounded_dns_chunk(&mut wire, &vec![0xAB; split_at]).expect("first part fits");
    append_bounded_dns_chunk(&mut wire, &vec![0xCD; MAX_DOH_RESPONSE_BYTES - split_at])
        .expect("exact 65535 fits");
    assert_eq!(wire.len(), MAX_DOH_RESPONSE_BYTES);
    assert!(
        append_bounded_dns_chunk(&mut wire, &[0xEF]).is_err(),
        "65536th byte must be rejected"
    );
    assert_eq!(wire.len(), MAX_DOH_RESPONSE_BYTES);
    let (final_pkt, final_age) = finalize_doh_reply(wire, expected_age).expect("65535 finalizes");
    assert_eq!(final_pkt.len(), MAX_DOH_RESPONSE_BYTES);
    assert_eq!(final_age, expected_age);
}

fn choose<'a>(u: &mut Unstructured<'_>, items: &'a [&'a str]) -> arbitrary::Result<&'a str> {
    let idx = u.int_in_range(0..=items.len() - 1)?;
    Ok(items[idx])
}

fn randomize_case(u: &mut Unstructured<'_>, s: &str) -> String {
    s.chars()
        .map(|ch| {
            if u.arbitrary::<bool>().unwrap_or(false) {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect()
}

fn gen_quoted_safe_ascii(u: &mut Unstructured<'_>, max_len: usize) -> arbitrary::Result<String> {
    let len = u.int_in_range(0..=max_len)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let b = u.int_in_range(0u8..=96)?;
        let ch = match b {
            0 => '\t',
            1..=95 => (0x20 + (b - 1)) as char,
            _ => ';',
        };
        out.push(ch);
    }
    Ok(out)
}
