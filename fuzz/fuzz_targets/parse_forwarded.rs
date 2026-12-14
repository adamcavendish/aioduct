#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aioduct::forwarded::{ForwardedElement, format_forwarded, parse_forwarded};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_GENERATED_ELEMENTS: usize = 6;
const HOST_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789.-:,;\"\\ ";
const PROTO_VALUES: &[&str] = &["http", "https", "h2c"];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    if let Ok(text) = std::str::from_utf8(data) {
        fuzz_raw_forwarded(text);
    }
    fuzz_structured_forwarded(data);
});

fn fuzz_raw_forwarded(text: &str) {
    let parsed = parse_forwarded(text);
    let non_empty: Vec<ForwardedElement> = parsed
        .into_iter()
        .filter(|elem| !elem.to_header_value().is_empty())
        .collect();
    let formatted = format_forwarded(&non_empty);
    let reparsed = parse_forwarded(&formatted);

    assert_eq!(
        reparsed.len(),
        non_empty.len(),
        "idempotence count mismatch for raw={text:?}, formatted={formatted:?}"
    );
    assert_eq!(
        format_forwarded(&reparsed),
        formatted,
        "idempotence serialization mismatch for raw={text:?}"
    );
}

fn fuzz_structured_forwarded(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(count) = u.int_in_range(1..=MAX_GENERATED_ELEMENTS) else {
        return;
    };

    let mut elements = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(elem) = gen_non_empty_element(&mut u) else {
            return;
        };
        elements.push(elem);
    }

    let formatted = format_forwarded(&elements);
    let reparsed = parse_forwarded(&formatted);
    assert_eq!(
        reparsed.len(),
        elements.len(),
        "structured count mismatch for {formatted:?}"
    );
    for (actual, expected) in reparsed.iter().zip(&elements) {
        assert_eq!(
            actual.to_header_value(),
            expected.to_header_value(),
            "element mismatch for {formatted:?}"
        );
    }

    // RFC 7239 §4 allows empty semicolon-separated pairs and case-insensitive parameter names.
    let padded = elements
        .iter()
        .map(|elem| format!(";{};;", uppercase_keys(&elem.to_header_value())))
        .collect::<Vec<_>>()
        .join(" , ");
    let parsed_padded = parse_forwarded(&padded);
    assert_eq!(
        format_forwarded(&parsed_padded),
        formatted,
        "padded/uppercase mismatch for {padded:?}"
    );
}

fn gen_non_empty_element(u: &mut Unstructured<'_>) -> arbitrary::Result<ForwardedElement> {
    let mut elem = ForwardedElement::new();
    let mut has_any = false;

    if u.arbitrary::<bool>()? {
        elem = match u.int_in_range(0..=2)? {
            0 => elem.by_ip(gen_ipv4(u)?),
            1 => elem.by_ip(gen_ipv6(u)?),
            _ => elem.by("_proxy.1"),
        };
        has_any = true;
    }

    if u.arbitrary::<bool>()? {
        elem = match u.int_in_range(0..=3)? {
            0 => elem.forwarded_for_ip(gen_ipv4(u)?),
            1 => elem.forwarded_for_ip(gen_ipv6(u)?),
            2 => {
                let port: u16 = u.arbitrary()?;
                elem.forwarded_for(format!("192.0.2.60:{port}"))
            }
            _ => elem.forwarded_for("_gazonk"),
        };
        has_any = true;
    }

    if u.arbitrary::<bool>()? {
        let len = u.int_in_range(0..=24)?;
        let mut host = String::with_capacity(len);
        for _ in 0..len {
            let idx = u.int_in_range(0..=HOST_ALPHABET.len() - 1)?;
            host.push(char::from(HOST_ALPHABET[idx]));
        }
        elem = elem.host(host);
        has_any = true;
    }

    if !has_any || u.arbitrary::<bool>()? {
        let idx = u.int_in_range(0..=PROTO_VALUES.len() - 1)?;
        elem = elem.proto(PROTO_VALUES[idx]);
    }

    Ok(elem)
}

fn gen_ipv4(u: &mut Unstructured<'_>) -> arbitrary::Result<IpAddr> {
    let octets: [u8; 4] = u.arbitrary()?;
    Ok(IpAddr::V4(Ipv4Addr::from(octets)))
}

fn gen_ipv6(u: &mut Unstructured<'_>) -> arbitrary::Result<IpAddr> {
    let segments: [u16; 8] = u.arbitrary()?;
    Ok(IpAddr::V6(Ipv6Addr::from(segments)))
}

fn uppercase_keys(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_key = true;

    for ch in encoded.chars() {
        if in_quotes {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                out.push(ch);
            }
            '=' => {
                in_key = false;
                out.push(ch);
            }
            ';' => {
                in_key = true;
                out.push(ch);
            }
            other if in_key => out.push(other.to_ascii_uppercase()),
            other => out.push(other),
        }
    }

    out
}
