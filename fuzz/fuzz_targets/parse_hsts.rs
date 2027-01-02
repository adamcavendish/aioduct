#![no_main]

use std::collections::HashSet;

use aioduct::HstsStore;
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{HeaderValue, STRICT_TRANSPORT_SECURITY};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_EXTENSION_DIRECTIVES: usize = 3;

const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const TOKEN_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~";
const QUOTED_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 ;=,\"\\-._:/";

const IP_LITERAL_HOSTS: &[&str] = &[
    "127.0.0.1",
    "127.0.0.1:443",
    "127.0.0.1.",
    "0.0.1",
    "127.1",
    "2130706433",
    "0x7f000001",
    "127.0.0.%31",
    "１２７.０.０.１",
    "１２７。０。０。１",
    "::1",
    "[::1]",
    "[::1]:443",
    "[v1.example]",
];

const INVALID_HOSTS: &[&str] = &[
    "",
    ".",
    "..",
    ".example.com",
    "。example.com",
    "example.com..",
    "example.com。。",
    "sub..example.com",
    "sub。。example.com",
    "example.com:+443",
    "example.com..:443",
    "ex\r\nample.com",
    "example.com\r\n",
    "\r\nexample.com",
    "\texample.com\n",
    " example.com ",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_hsts(data);
    fuzz_structured_hsts(data);
});

fn fuzz_raw_hsts(data: &[u8]) {
    let mut single = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(data) {
        single.append(STRICT_TRANSPORT_SECURITY, value);
    }
    exercise_raw_headers(&single, data);

    let mut multi = HeaderMap::new();
    for line in data.split(|byte| *byte == b'\n').take(8) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(STRICT_TRANSPORT_SECURITY, value);
        }
    }
    exercise_raw_headers(&multi, data);
}

fn exercise_raw_headers(headers: &HeaderMap, raw: &[u8]) {
    let store = HstsStore::new();
    store.store_from_response("example.com", headers);

    for ip in IP_LITERAL_HOSTS {
        store.store_from_response(ip, headers);
        assert!(
            !store.should_upgrade(ip),
            "IP literal host must never upgrade: {ip}"
        );
    }
    for invalid in INVALID_HOSTS {
        store.store_from_response(invalid, headers);
        assert!(
            !store.should_upgrade(invalid),
            "malformed host must never upgrade: {invalid}"
        );
    }

    let upgraded = store.should_upgrade("example.com");
    assert_eq!(store.should_upgrade("EXAMPLE.COM"), upgraded);
    assert_eq!(store.should_upgrade("example.com."), upgraded);
    assert_eq!(store.should_upgrade("example。com"), upgraded);
    assert_eq!(store.should_upgrade("example．com"), upgraded);
    assert_eq!(store.should_upgrade("example｡com"), upgraded);
    assert_eq!(store.should_upgrade("example.com。"), upgraded);
    assert_eq!(store.should_upgrade("example.com:80"), upgraded);

    if upgraded {
        let mut clear = HeaderMap::new();
        clear.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=0"),
        );
        store.store_from_response("example.com.", &clear);
        assert!(
            !store.should_upgrade("example.com"),
            "max-age=0 via trailing-dot spelling must remove stored HSTS policy"
        );
    }

    if let Ok(host) = std::str::from_utf8(raw) {
        let _ = store.should_upgrade(host);
        store.store_from_response(host, headers);
    }
}

fn fuzz_structured_hsts(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(domain) = gen_domain(&mut u) else {
        return;
    };
    let subdomain = format!("sub.{domain}");
    let sibling = format!("not{domain}");

    let Ok(max_age_kind) = u.int_in_range(0u8..=2) else {
        return;
    };
    let (max_age_digits, is_zero) = match max_age_kind {
        0 => ("0".to_string(), true),
        1 => {
            let Ok(secs) = u.int_in_range(1u64..=86_400) else {
                return;
            };
            (secs.to_string(), false)
        }
        _ => ("999999999999999999999999999999".to_string(), false),
    };

    let Ok(include_subdomains) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(quote_max_age) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(escape_digits) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(ext_count) = u.int_in_range(0usize..=MAX_EXTENSION_DIRECTIVES) else {
        return;
    };

    let mut directives = Vec::with_capacity(2 + ext_count);
    let max_age_name = if u.arbitrary::<bool>().unwrap_or(false) {
        "MAX-AGE"
    } else {
        "max-age"
    };
    let max_age_val = if quote_max_age {
        if escape_digits {
            let escaped: String = max_age_digits.chars().map(|c| format!("\\{c}")).collect();
            format!("\"{escaped}\"")
        } else {
            format!("\"{max_age_digits}\"")
        }
    } else {
        max_age_digits
    };
    let eq_pad = if u.arbitrary::<bool>().unwrap_or(false) {
        " = "
    } else {
        "="
    };
    directives.push(format!("{max_age_name}{eq_pad}{max_age_val}"));

    if include_subdomains {
        let flag = match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => "includeSubDomains",
            1 => "INCLUDESUBDOMAINS",
            _ => "includesubdomains",
        };
        directives.push(flag.to_string());
    }

    let mut used_names: HashSet<String> =
        HashSet::from(["max-age".to_string(), "includesubdomains".to_string()]);
    for idx in 0..ext_count {
        let Ok(mut name) = gen_string(&mut u, TOKEN_ALPHABET, 1..=10) else {
            return;
        };
        while !used_names.insert(name.to_ascii_lowercase()) {
            name.push(char::from(b'a' + (idx as u8 % 26)));
        }
        let directive = match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => name,
            1 => {
                let Ok(val) = gen_string(&mut u, TOKEN_ALPHABET, 1..=12) else {
                    return;
                };
                format!("{name}={val}")
            }
            _ => {
                let Ok(val) = gen_string(&mut u, QUOTED_ALPHABET, 0..=24) else {
                    return;
                };
                format!("{name}=\"{}\"", escape_quoted(&val))
            }
        };
        directives.push(directive);
    }

    // Rotate directive order to exercise order-independence (RFC 6797 §6.1).
    let rotate_by = u.int_in_range(0usize..=directives.len() - 1).unwrap_or(0);
    directives.rotate_left(rotate_by);

    let header_str = if u.arbitrary::<bool>().unwrap_or(false) {
        format!("; {}; ", directives.join(" ; ; "))
    } else {
        directives.join("; ")
    };
    let Ok(first_val) = HeaderValue::from_str(&header_str) else {
        return;
    };

    // Append a conflicting second STS header to verify RFC 6797 §8.1 first-header-only semantics.
    let mut headers = HeaderMap::new();
    headers.append(STRICT_TRANSPORT_SECURITY, first_val);
    let second_val = if is_zero {
        HeaderValue::from_static("max-age=3600; includeSubDomains")
    } else if include_subdomains {
        HeaderValue::from_static("max-age=0")
    } else {
        HeaderValue::from_static("max-age=3600; includeSubDomains")
    };
    headers.append(STRICT_TRANSPORT_SECURITY, second_val);

    let store = HstsStore::new();
    if is_zero {
        let mut seed = HeaderMap::new();
        seed.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=3600; includeSubDomains"),
        );
        store.store_from_response(&domain, &seed);
        assert!(store.should_upgrade(&domain));
        assert!(store.should_upgrade(&subdomain));

        store.store_from_response(&domain, &headers);
        assert!(
            !store.should_upgrade(&domain),
            "first header max-age=0 must remove policy even with second header: {header_str}"
        );
        assert!(!store.should_upgrade(&subdomain));
    } else {
        let store_host = if u.arbitrary::<bool>().unwrap_or(false) {
            format!("{}:443", domain.to_ascii_uppercase())
        } else {
            format!("{domain}.")
        };
        store.store_from_response(&store_host, &headers);

        assert!(
            store.should_upgrade(&domain),
            "valid STS header must enable upgrade for {domain}: {header_str}"
        );
        assert!(store.should_upgrade(&domain.to_ascii_uppercase()));
        assert!(store.should_upgrade(&format!("{domain}.")));
        assert!(store.should_upgrade(&format!("{domain}:80")));
        assert_eq!(
            store.should_upgrade(&subdomain),
            include_subdomains,
            "includeSubDomains mismatch for {header_str}"
        );
        assert!(!store.should_upgrade(&sibling));
        assert!(!store.should_upgrade(&format!(".{domain}")));
        assert!(!store.should_upgrade(&format!("{domain}..")));
        assert!(!store.should_upgrade(&format!("{domain}:+443")));
    }

    // Invalid first header must not fall through to a valid second header (RFC 6797 §8.1).
    let invalid_store = HstsStore::new();
    let mut invalid_first = HeaderMap::new();
    invalid_first.append(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=60; includeSubDomains=true"),
    );
    invalid_first.append(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=3600"),
    );
    invalid_store.store_from_response(&domain, &invalid_first);
    assert!(!invalid_store.should_upgrade(&domain));
}

fn gen_domain(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let labels = u.int_in_range(2usize..=3)?;
    let mut parts = Vec::with_capacity(labels);
    for _ in 0..labels {
        let mut label = gen_string(u, LABEL_ALPHABET, 1..=8)?;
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
