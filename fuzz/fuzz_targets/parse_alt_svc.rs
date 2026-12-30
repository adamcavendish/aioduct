#![no_main]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use aioduct::__fuzz::alt_svc::{
    MAX_ALTERNATIVES, ParsedAltSvcEntry, parse_alt_svc, parse_alt_svc_headers, parse_authority,
};
use arbitrary::Unstructured;
use http::Version;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_RAW_LINES: usize = 16;
const MAX_STRUCTURED_ITEMS: usize = 8;
const DEFAULT_MAX_AGE_SECS: u64 = 86_400;

const HOST_LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PARAM_VALUE_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyz0123456789 ;=,\"\\-._:/clearCLEARma=0";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_alt_svc(data);
    fuzz_structured_alt_svc(data);
});

fn fuzz_raw_alt_svc(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Some((host, port)) = parse_authority(text) {
        assert_ne!(port, 0, "parse_authority accepted port 0 for {text:?}");
        let formatted = format!("{host}:{port}");
        assert_eq!(
            parse_authority(&formatted),
            Some((host, port)),
            "parse_authority round-trip failed for {formatted:?}"
        );
    }

    let lines: Vec<&str> = text.split('\n').take(MAX_RAW_LINES).collect();
    exercise_raw_lines(&[text]);
    exercise_raw_lines(&lines);
}

fn exercise_raw_lines(lines: &[&str]) {
    let fresh = parse_alt_svc_headers(lines.iter().copied(), Duration::ZERO);
    if let Some(entries) = &fresh {
        assert_entries_invariants(entries);
    }

    let ages = [
        Duration::from_secs(1),
        Duration::from_secs(3600),
        Duration::from_secs(DEFAULT_MAX_AGE_SECS),
        Duration::from_secs(u64::MAX),
    ];
    let mut prev_len = fresh.as_ref().map(Vec::len);
    for age in ages {
        let aged = parse_alt_svc_headers(lines.iter().copied(), age);
        match (&fresh, &aged) {
            (None, Some(_)) => {
                panic!("positive age {age:?} recognized Alt-Svc that age=0 rejected: {lines:?}");
            }
            (Some(_), None) => {
                panic!("positive age {age:?} dropped recognition of valid Alt-Svc: {lines:?}");
            }
            (Some(_), Some(entries)) => {
                assert_entries_invariants(entries);
                if let Some(prev) = prev_len {
                    assert!(
                        entries.len() <= prev,
                        "entry count grew as age increased ({prev} -> {}) for {lines:?}",
                        entries.len()
                    );
                }
                prev_len = Some(entries.len());
            }
            (None, None) => {}
        }
    }

    // RFC 7838 §3: adding an exact lowercase "clear" line must invalidate everything.
    let mut with_clear: Vec<&str> = lines.to_vec();
    with_clear.push("clear");
    let cleared = parse_alt_svc_headers(with_clear.iter().copied(), Duration::ZERO);
    assert_eq!(
        cleared,
        Some(Vec::new()),
        "exact `clear` header line must always yield Some(empty)"
    );
}

fn assert_entries_invariants(entries: &[ParsedAltSvcEntry]) {
    assert!(entries.len() <= MAX_ALTERNATIVES);
    for entry in entries {
        assert_ne!(entry.port, 0, "AltSvcEntry port must be non-zero");
        assert!(
            !entry.max_age.is_zero(),
            "AltSvcEntry with zero max_age must not be retained"
        );
        assert!(
            matches!(
                entry.protocol,
                Version::HTTP_3 | Version::HTTP_2 | Version::HTTP_11
            ),
            "unexpected protocol {:?}",
            entry.protocol
        );
        assert_eq!(entry.supports_h3, entry.protocol == Version::HTTP_3);
        if let Some(host) = &entry.host {
            assert!(!host.is_empty(), "Some(host) must not be empty");
            let formatted = format!("{host}:{}", entry.port);
            assert_eq!(
                parse_authority(&formatted),
                Some((host.clone(), entry.port)),
                "parsed AltSvcEntry host/port failed parse_authority: {formatted:?}"
            );
        }
    }
}

fn fuzz_structured_alt_svc(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(count) = u.int_in_range(1..=MAX_STRUCTURED_ITEMS) else {
        return;
    };
    let Ok(age_secs) = u.int_in_range(0u64..=100_000) else {
        return;
    };
    let age = Duration::from_secs(age_secs);

    let mut raw_elements = Vec::with_capacity(count);
    let mut expected_entries = Vec::new();
    let mut expected_recognized = false;

    for _ in 0..count {
        let Ok(kind) = u.int_in_range(0u8..=7) else {
            return;
        };
        match kind {
            // Non-lowercase "Clear"/"CLEAR"/"cLeAr" must NOT clear or be recognized.
            0 => {
                let fake_clear = match u.int_in_range(0u8..=2).unwrap_or(0) {
                    0 => "Clear",
                    1 => "CLEAR",
                    _ => "cLeAr",
                };
                raw_elements.push(fake_clear.to_owned());
            }
            // Syntactically valid unknown ALPN replaces cached entries (RFC 7838 §3.1)
            // without retaining an unsupported entry.
            1 => {
                let unknown_proto = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => "h3-29",
                    1 => "quic",
                    2 => "spdy%2F3.1",
                    _ => "h1",
                };
                raw_elements.push(format!("{unknown_proto}=\":443\"; ma=3600"));
                expected_recognized = true;
            }
            // Valid recognized alternative service.
            _ => {
                let Ok((formatted, entry)) = gen_valid_alt_svc_item(&mut u) else {
                    return;
                };
                raw_elements.push(formatted);
                expected_recognized = true;
                let adjusted_ma = entry.max_age.saturating_sub(age);
                if !adjusted_ma.is_zero() {
                    expected_entries.push(ParsedAltSvcEntry {
                        max_age: adjusted_ma,
                        ..entry
                    });
                }
            }
        }
    }

    let expected = expected_recognized.then_some(expected_entries);
    let single_line = raw_elements.join(", ");

    let actual_single = parse_alt_svc(&single_line, age);
    let actual_multi = parse_alt_svc_headers(raw_elements.iter().map(String::as_str), age);

    assert_eq!(
        actual_single, expected,
        "single-line Alt-Svc mismatch for {single_line:?} (age={age:?})"
    );
    assert_eq!(
        actual_multi, expected,
        "multi-line Alt-Svc mismatch for {raw_elements:?} (age={age:?})"
    );

    // Inserting exact `%s"clear"` anywhere in the list (same line or separate line)
    // MUST invalidate all alternatives and return Some(empty).
    let pos = u.int_in_range(0..=raw_elements.len()).unwrap_or(0);
    let mut cleared_elements = raw_elements.clone();
    cleared_elements.insert(pos, "clear".to_owned());
    let cleared_single = cleared_elements.join(", ");
    assert_eq!(
        parse_alt_svc(&cleared_single, age),
        Some(Vec::new()),
        "exact `clear` in single line failed to clear: {cleared_single:?}"
    );
    assert_eq!(
        parse_alt_svc_headers(cleared_elements.iter().map(String::as_str), age),
        Some(Vec::new()),
        "exact `clear` in multi-line failed to clear: {cleared_elements:?}"
    );

    // Malformed / non-lowercase-clear / non-canonical percent-encoding inputs must be rejected when alone.
    for invalid in [
        "CLEAR",
        "Clear",
        "cLeAr",
        "h3=:443",
        r#"h3=":0""#,
        r#"h3="::1""#,
        r#"h3="[not-v6]:443""#,
        r#"h3="user@host:443""#,
        r#"h3=":443"trailing"#,
        r#"h3=":65536""#,
        r#"h3 = ":443""#,
        r#"http%2f1.1=":443""#,
        r#"%683=":443""#,
        r#"h3%2=":443""#,
    ] {
        assert!(
            parse_alt_svc(invalid, Duration::ZERO).is_none(),
            "malformed Alt-Svc `{invalid}` should be rejected"
        );
    }
}

fn gen_valid_alt_svc_item(
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<(String, ParsedAltSvcEntry)> {
    let (proto_wire, protocol) = match u.int_in_range(0u8..=2)? {
        0 => ("h3", Version::HTTP_3),
        1 => ("h2", Version::HTTP_2),
        _ => ("http%2F1.1", Version::HTTP_11),
    };

    let port = u.int_in_range(1u16..=u16::MAX)?;
    let host: Option<String> = match u.int_in_range(0u8..=3)? {
        0 => None,
        1 => Some(gen_hostname(u)?),
        2 => {
            let octets: [u8; 4] = u.arbitrary()?;
            Some(Ipv4Addr::from(octets).to_string())
        }
        _ => {
            let segs: [u16; 8] = u.arbitrary()?;
            Some(format!("[{}]", Ipv6Addr::from(segs)))
        }
    };

    let raw_authority = match &host {
        Some(h) => format!("{h}:{port}"),
        None => format!(":{port}"),
    };
    let wire_authority = if u.arbitrary::<bool>()? {
        // Exercise RFC 7838 §3 quoted-pair unescaping inside alt-authority.
        raw_authority.replace(':', "\\:")
    } else {
        raw_authority
    };

    let mut out = format!("{proto_wire}=\"{wire_authority}\"");
    let mut expected_ma = Duration::from_secs(DEFAULT_MAX_AGE_SECS);

    let param_count = u.int_in_range(0u8..=4)?;
    for _ in 0..param_count {
        match u.int_in_range(0u8..=6)? {
            0 => {
                // Valid `ma` directive (case-insensitive name, optional quotes/escapes).
                let secs = match u.int_in_range(0u8..=3)? {
                    0 => 0u64,
                    1 => u.int_in_range(1u64..=200_000)?,
                    2 => u64::MAX,
                    _ => {
                        // Overflow decimal saturates to u64::MAX.
                        let ma_name = if u.arbitrary::<bool>()? { "MA" } else { "ma" };
                        out.push_str(&format!("; {ma_name}=999999999999999999999999999999"));
                        expected_ma = Duration::from_secs(u64::MAX);
                        continue;
                    }
                };
                let ma_name = match u.int_in_range(0u8..=2)? {
                    0 => "ma",
                    1 => "Ma",
                    _ => "MA",
                };
                let val_str = if u.arbitrary::<bool>()? {
                    format!("\"{secs}\"")
                } else {
                    secs.to_string()
                };
                let eq = if u.arbitrary::<bool>()? { " = " } else { "=" };
                out.push_str(&format!("; {ma_name}{eq}{val_str}"));
                expected_ma = Duration::from_secs(secs);
            }
            1 => {
                // Malformed `ma` parameter MUST be ignored (leaves current max_age intact).
                let bad_ma = match u.int_in_range(0u8..=3)? {
                    0 => r#"ma="17"x"#,
                    1 => r#"ma=" 0""#,
                    2 => "ma=notanumber",
                    _ => "ma=-5",
                };
                out.push_str(&format!("; {bad_ma}"));
            }
            2 => {
                // RFC 7838 §3.1 `persist=1` is recognized; other values are ignored.
                if u.arbitrary::<bool>()? {
                    out.push_str("; persist=1");
                } else {
                    out.push_str("; persist=0");
                }
            }
            3 => {
                // Quoted unknown parameter embedding `clear`, commas, semicolons, `ma=0`.
                out.push_str(r#"; note="clear, h2=\":80\"; ma=0""#);
            }
            _ => {
                // Arbitrary unknown parameter with escaped quoted string.
                let val = gen_string(u, PARAM_VALUE_ALPHABET, 0..=16)?;
                out.push_str(&format!("; ext=\"{}\"", escape_quoted(&val)));
            }
        }
    }

    let entry = ParsedAltSvcEntry {
        protocol,
        host,
        port,
        max_age: expected_ma,
        supports_h3: protocol == Version::HTTP_3,
    };
    Ok((out, entry))
}

fn gen_hostname(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let labels = u.int_in_range(2usize..=3)?;
    let mut parts = Vec::with_capacity(labels);
    for _ in 0..labels {
        let mut label = gen_string(u, HOST_LABEL_ALPHABET, 1..=8)?;
        if label.bytes().all(|b| b.is_ascii_digit()) {
            label.push('a');
        }
        parts.push(label);
    }
    Ok(parts.join("."))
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

fn escape_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out
}
