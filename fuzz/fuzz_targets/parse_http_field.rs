#![no_main]

use aioduct::__fuzz::decompress::parse_content_encodings;
use aioduct::__fuzz::http_field::{
    directive, is_token, parse_quoted_string_strict, split_unquoted,
};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{CONTENT_ENCODING, HeaderValue};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_ITEMS: usize = 8;
const OWS_SAMPLES: &[&str] = &["", " ", "\t", " \t "];
const CODING_SAMPLES: &[&str] = &[
    "gzip",
    "GZIP",
    "x-gzip",
    "X-GZip",
    "deflate",
    "DEFLATE",
    "br",
    "BR",
    "zstd",
    "Zstd",
    "identity",
    "IDENTITY",
    "custom-enc",
    "",
];
const FORBIDDEN_CTLS: &[char] = &[
    '\0', '\x01', '\x08', '\n', '\x0b', '\x0c', '\r', '\x1f', '\x7f',
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_http_field(data);
    fuzz_structured_http_field(data);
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

fn fuzz_raw_http_field(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    // 1. is_token invariants (RFC 9110 §5.6.2).
    if is_token(&text) {
        assert!(!text.is_empty());
        assert!(text.is_ascii());
        assert!(
            !text.bytes().any(|b| b <= 0x20 || b == 0x7F),
            "token accepted whitespace or control byte: {text:?}"
        );
        assert!(
            !text.bytes().any(|b| b"\"(),/:;<=>?@[\\]{}".contains(&b)),
            "token accepted RFC 9110 delimiter: {text:?}"
        );
    }

    // 2. split_unquoted must never panic and joining back with separator reproduces input.
    for sep in [',', ';'] {
        let parts = split_unquoted(&text, sep);
        assert!(!parts.is_empty());
        let rejoined = parts.join(&sep.to_string());
        assert_eq!(rejoined, text.as_ref());
    }

    // 3. parse_quoted_string_strict invariants (RFC 9110 §5.6.4).
    if let Some((decoded, remainder)) = parse_quoted_string_strict(&text) {
        assert!(text.starts_with('"'));
        assert!(text.ends_with(remainder));
        assert!(
            !decoded.chars().any(is_forbidden_ctl),
            "parse_quoted_string_strict leaked CTL char: raw={text:?}, decoded={decoded:?}"
        );
        // Round-trip: re-quoting decoded must yield the exact same value with empty remainder.
        let requoted = quote_escape(&decoded);
        assert_eq!(
            parse_quoted_string_strict(&requoted),
            Some((decoded, "")),
            "quoted-string round-trip mismatch for {requoted:?}"
        );
    }

    // 4. directive invariants.
    if let Some((name, value)) = directive(&text) {
        assert!(
            is_token(name),
            "directive accepted non-token name: {name:?}"
        );
        if let Some(val) = value {
            assert!(
                !val.chars().any(is_forbidden_ctl),
                "directive leaked CTL char in value: raw={text:?}, val={val:?}"
            );
        }
    }

    // 5. Content-Encoding header list parsing on arbitrary raw HeaderValues.
    let mut headers = HeaderMap::new();
    for line in data.split(|&b| b == b'\n').take(MAX_ITEMS) {
        if let Ok(hv) = HeaderValue::from_bytes(line) {
            headers.append(CONTENT_ENCODING, hv);
        }
    }
    let encodings = parse_content_encodings(&headers);
    for enc in &encodings {
        assert!(!enc.is_empty(), "empty encoding leaked");
        assert!(
            !enc.starts_with([' ', '\t']) && !enc.ends_with([' ', '\t']),
            "untrimmed OWS in encoding: {enc:?}"
        );
        assert!(
            !enc.bytes().any(|b| b.is_ascii_uppercase()),
            "encoding not lowercased: {enc:?}"
        );
        assert_ne!(enc, "identity", "identity must be dropped");
        assert_ne!(enc, "x-gzip", "x-gzip must be canonicalized to gzip");
    }
}

fn fuzz_structured_http_field(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. Quoted-string exact round-trip with arbitrary suffix and quote/backslash escapes.
    let Ok(clean) = gen_quoted_safe_string(&mut u, 32) else {
        return;
    };
    let Ok(suffix) = gen_quoted_safe_string(&mut u, 16) else {
        return;
    };
    let wire = format!("{}{suffix}", quote_escape(&clean));
    let parsed = parse_quoted_string_strict(&wire).unwrap_or_else(|| {
        panic!("valid quoted-string rejected: {wire:?}");
    });
    assert_eq!(parsed.0, clean);
    assert_eq!(parsed.1, suffix.as_str());

    // 2. CTL/CRLF rejection inside quoted strings (bare and escaped) and around `=`.
    let Ok(ctl_idx) = u.int_in_range(0..=FORBIDDEN_CTLS.len() - 1) else {
        return;
    };
    let ctl = FORBIDDEN_CTLS[ctl_idx];
    let escaped_prefix = quote_escape(&clean);
    let inner = &escaped_prefix[1..escaped_prefix.len() - 1];
    assert_eq!(
        parse_quoted_string_strict(&format!("\"{inner}{ctl}\"")),
        None,
        "bare CTL {ctl:?} in quoted-string must be rejected"
    );
    assert_eq!(
        parse_quoted_string_strict(&format!("\"{inner}\\{ctl}\"")),
        None,
        "escaped CTL {ctl:?} in quoted-pair must be rejected"
    );
    assert_eq!(
        directive(&format!("tok{ctl}=val")),
        None,
        "CTL before '=' in directive must be rejected"
    );
    assert_eq!(
        directive(&format!("tok={ctl}val")),
        None,
        "CTL after '=' in directive must be rejected"
    );
    assert_eq!(
        directive(&format!("tok=\"{inner}{ctl}\"")),
        None,
        "CTL inside quoted directive value must be rejected"
    );

    // 3. Valid directive round-trip (token value and quoted-string value with HTTP OWS).
    let Ok(ows_l) = choose_ows(&mut u) else {
        return;
    };
    let Ok(ows_r) = choose_ows(&mut u) else {
        return;
    };
    let quoted_dir = format!("param-1{ows_l}={ows_r}{}", quote_escape(&clean));
    let (dname, dval) = directive(&quoted_dir).unwrap_or_else(|| {
        panic!("valid quoted directive rejected: {quoted_dir:?}");
    });
    assert_eq!(dname, "param-1");
    assert_eq!(dval.as_deref(), Some(clean.as_str()));

    // 4. split_unquoted preserves exact element count when quoted values embed separator.
    let Ok(sep) = u.arbitrary::<bool>().map(|b| if b { ',' } else { ';' }) else {
        return;
    };
    let Ok(elem_count) = u.int_in_range(1..=MAX_ITEMS) else {
        return;
    };
    let mut elements = Vec::with_capacity(elem_count);
    for idx in 0..elem_count {
        let Ok(val) = gen_quoted_safe_string(&mut u, 16) else {
            return;
        };
        elements.push(format!("k{idx}={}", quote_escape(&val)));
    }
    let joined = elements.join(&sep.to_string());
    let split = split_unquoted(&joined, sep);
    assert_eq!(
        split,
        elements.iter().map(String::as_str).collect::<Vec<_>>(),
        "split_unquoted broke quoted element on separator {sep:?}: {joined:?}"
    );

    // 5. Content-Encoding single-header vs multi-header equivalence.
    let Ok(coding_count) = u.int_in_range(1..=MAX_ITEMS) else {
        return;
    };
    let mut raw_tokens = Vec::with_capacity(coding_count);
    let mut expected = Vec::new();
    for _ in 0..coding_count {
        let Ok(c_idx) = u.int_in_range(0..=CODING_SAMPLES.len() - 1) else {
            return;
        };
        let Ok(l) = choose_ows(&mut u) else {
            return;
        };
        let Ok(r) = choose_ows(&mut u) else {
            return;
        };
        let tok = CODING_SAMPLES[c_idx];
        raw_tokens.push(format!("{l}{tok}{r}"));
        if !tok.is_empty() && !tok.eq_ignore_ascii_case("identity") {
            if tok.eq_ignore_ascii_case("x-gzip") {
                expected.push("gzip".to_owned());
            } else {
                expected.push(tok.to_ascii_lowercase());
            }
        }
    }

    let mut single = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&raw_tokens.join(",")) {
        single.insert(CONTENT_ENCODING, hv);
        assert_eq!(parse_content_encodings(&single), expected);
    }

    let mut multi = HeaderMap::new();
    for tok in &raw_tokens {
        if let Ok(hv) = HeaderValue::from_str(tok) {
            multi.append(CONTENT_ENCODING, hv);
        }
    }
    assert_eq!(parse_content_encodings(&multi), expected);
}

fn gen_quoted_safe_string(u: &mut Unstructured<'_>, max_len: usize) -> arbitrary::Result<String> {
    const SAFE: &[&str] = &[
        "a", "Z", "0", " ", "\t", "\"", "\\", ",", ";", "=", ":", "/", "café",
    ];
    let len = u.int_in_range(0..=max_len)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=SAFE.len() - 1)?;
        out.push_str(SAFE[idx]);
    }
    Ok(out)
}

fn choose_ows(u: &mut Unstructured<'_>) -> arbitrary::Result<&'static str> {
    let idx = u.int_in_range(0..=OWS_SAMPLES.len() - 1)?;
    Ok(OWS_SAMPLES[idx])
}
