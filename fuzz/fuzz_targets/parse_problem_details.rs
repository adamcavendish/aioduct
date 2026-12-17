#![no_main]

use aioduct::__fuzz::problem::{is_problem_json_content_type, parse_problem_details};
use aioduct::__fuzz::response_charset::{
    decode_with_resolved_encoding, extract_media_type_charset, resolve_text_encoding_name,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const OWS_SAMPLES: &[&str] = &["", " ", "\t", " \t "];
const DEFAULT_ENCODINGS: &[&str] = &["utf-8", "iso-8859-1", "shift_jis", "bogus-default"];
const FORBIDDEN_CTLS: &[char] = &[
    '\0', '\x01', '\x08', '\n', '\x0b', '\x0c', '\r', '\x1f', '\x7f',
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_problem_and_charset(data);
    fuzz_structured_problem_and_charset(data);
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

fn fuzz_raw_problem_and_charset(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    // 1. Problem Details Content-Type validator invariants (RFC 9457 §3 / RFC 9110 §8.3.1).
    if is_problem_json_content_type(&text) {
        let trimmed = text.trim_matches([' ', '\t']);
        let essence = trimmed
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        assert!(
            essence.eq_ignore_ascii_case("application/problem+json"),
            "accepted non-problem+json essence: {text:?}"
        );
        assert!(
            !text.chars().any(is_forbidden_ctl),
            "is_problem_json_content_type accepted forbidden CTL: {text:?}"
        );
    }

    // 2. ProblemDetails JSON deserialization invariants (RFC 9457 §3.1 / §3.2).
    if let Ok(pd) = parse_problem_details(data) {
        if let Some(code) = pd.status {
            assert!(
                (100..=999).contains(&code),
                "out-of-range HTTP status leaked: {code}"
            );
        }
        for std_key in ["type", "title", "status", "detail", "instance"] {
            assert!(
                !pd.extensions.contains_key(std_key),
                "standard RFC 9457 key `{std_key}` leaked into extensions"
            );
        }
    }

    // 3. Media-type charset extraction and text decoding invariants (RFC 9110 §§5.6.4, 5.6.6, 8.3.1, 8.3.2).
    if let Some(charset) = extract_media_type_charset(&text) {
        assert!(
            !charset.chars().any(is_forbidden_ctl),
            "extract_media_type_charset leaked forbidden CTL: {charset:?}"
        );
    }

    let split = data.len() / 2;
    let header_text = String::from_utf8_lossy(&data[..split]);
    let body_bytes = &data[split..];
    for &default_enc in DEFAULT_ENCODINGS {
        let enc_name = resolve_text_encoding_name(Some(&header_text), default_enc);
        assert!(!enc_name.is_empty());
        let _ = decode_with_resolved_encoding(Some(&header_text), default_enc, body_bytes);
    }
    let _ = decode_with_resolved_encoding(None, "utf-8", body_bytes);
}

fn fuzz_structured_problem_and_charset(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. Valid structured application/problem+json headers with arbitrary casing, OWS, and params.
    let Ok(ows_l) = choose(&mut u, OWS_SAMPLES) else {
        return;
    };
    let Ok(ows_r) = choose(&mut u, OWS_SAMPLES) else {
        return;
    };
    let base = randomize_case(&mut u, "application/problem+json");
    let valid_ct = format!(
        "{ows_l}{base}{ows_r}; ; charset=\"utf\\-8\"; ext={};",
        quote_escape(&gen_quoted_safe_ascii(&mut u, 16).unwrap_or_default())
    );
    assert!(
        is_problem_json_content_type(&valid_ct),
        "valid structured problem+json Content-Type rejected: {valid_ct:?}"
    );

    // Malformed application/problem+json variants must always reject.
    let ctl = FORBIDDEN_CTLS[u.int_in_range(0..=FORBIDDEN_CTLS.len() - 1).unwrap_or(0)];
    for bad in [
        "application / problem+json".to_owned(),
        "application/problem+json; bare".to_owned(),
        "application/problem+json; charset = utf-8".to_owned(),
        "application/problem+json; charset= utf-8".to_owned(),
        "application/problem+json; charset=\"unclosed".to_owned(),
        format!("application/problem+json; charset=\"utf-8{ctl}\""),
        format!("application/problem+json; charset=\"utf-8\\{ctl}\""),
        "application/problem+json, text/plain".to_owned(),
        "application/problem+json; charset=utf-8, text/plain".to_owned(),
        "\u{00A0}application/problem+json".to_owned(),
    ] {
        assert!(
            !is_problem_json_content_type(&bad),
            "malformed problem+json Content-Type must reject: {bad:?}"
        );
    }

    // 2. Structured RFC 9457 JSON object with valid fields, mismatched duplicate fields, and extensions.
    let status_code = u.int_in_range(100u16..=999).unwrap_or(404);
    let use_bad_dup = u.arbitrary::<bool>().unwrap_or(false);
    let json = if use_bad_dup {
        format!(
            r#"{{"type":"https://example.test/p","type":123,"title":"Err","title":[],"status":{status_code},"status":"bad","detail":"d","instance":"/i","custom":42}}"#
        )
    } else {
        format!(
            r#"{{"type":"https://example.test/p","title":"Err","status":{status_code},"detail":"d","instance":"/i","custom":42}}"#
        )
    };
    let pd = parse_problem_details(json.as_bytes()).expect("valid structured ProblemDetails");
    assert_eq!(pd.problem_type.as_deref(), Some("https://example.test/p"));
    assert_eq!(pd.title.as_deref(), Some("Err"));
    assert_eq!(pd.status, Some(status_code));
    assert_eq!(pd.detail.as_deref(), Some("d"));
    assert_eq!(pd.instance.as_deref(), Some("/i"));
    assert_eq!(pd.extensions.len(), 1);
    assert_eq!(
        pd.extensions.get("custom").and_then(|v| v.as_u64()),
        Some(42)
    );

    // Invalid status numbers (out of 100..=999, negative, float, string) must be ignored.
    let bad_status = match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => "99",
        1 => "1000",
        2 => "-404",
        3 => "404.5",
        _ => "\"404\"",
    };
    let bad_status_json = format!(r#"{{"title":"T","status":{bad_status}}}"#);
    let pd_bad = parse_problem_details(bad_status_json.as_bytes()).expect("bad status ignored");
    assert_eq!(pd_bad.title.as_deref(), Some("T"));
    assert_eq!(pd_bad.status, None);
    assert!(pd_bad.extensions.is_empty());

    // 3. Structured RFC 9110 §8.3.1 / §8.3.2 charset resolution invariants.
    let charset_param_name = randomize_case(&mut u, "charset");
    let latin_token = format!("{ows_l}text/plain{ows_r};{ows_l}{charset_param_name}=iso-8859-1");
    let latin_quoted =
        format!("{ows_l}Text/Plain{ows_r};{ows_l}{charset_param_name}=\"ISO-8859-1\"");
    let latin_escaped = format!(
        "{ows_l}text/plain{ows_r}; ; a=\"x;charset=utf-8\"; {charset_param_name}=\"iso\\-8859\\-1\";"
    );
    for ct in [&latin_token, &latin_quoted, &latin_escaped] {
        assert_eq!(
            resolve_text_encoding_name(Some(ct), "utf-8"),
            "windows-1252",
            "expected iso-8859-1 (windows-1252) for {ct:?}"
        );
        assert_eq!(
            decode_with_resolved_encoding(Some(ct), "utf-8", b"caf\xe9"),
            "caf\u{e9}"
        );
    }

    // Unknown charset MUST fall back to default_encoding (not hardcoded UTF-8).
    assert_eq!(
        resolve_text_encoding_name(Some("text/plain; charset=not-a-real-charset"), "iso-8859-1"),
        "windows-1252"
    );
    assert_eq!(
        resolve_text_encoding_name(Some("text/plain; charset=\"\""), "shift_jis"),
        "Shift_JIS"
    );
    assert_eq!(
        resolve_text_encoding_name(Some("text/plain; charset=not-a-real-charset"), "also-bogus"),
        "UTF-8"
    );

    // Malformed media-type MUST return None from extract_media_type_charset and fall back to default.
    for bad in [
        "text / plain; charset=iso-8859-1".to_owned(),
        "text/plain; charset = iso-8859-1".to_owned(),
        "text/plain; bogus; charset=iso-8859-1".to_owned(),
        format!("text/plain; charset=\"iso-8859-1{ctl}\""),
        "\u{00A0}text/plain; charset=iso-8859-1".to_owned(),
    ] {
        assert_eq!(extract_media_type_charset(&bad), None);
        assert_eq!(resolve_text_encoding_name(Some(&bad), "utf-8"), "UTF-8");
    }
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
