#![no_main]

use aioduct::__fuzz::wasmtime_policy::{
    check_header_and_limit_invariants, check_origin_policy_invariants,
};
use arbitrary::Unstructured;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue,
    PROXY_AUTHORIZATION,
};
use libfuzzer_sys::fuzz_target;

const ORIGINS: &[&str] = &[
    "http://example.com",
    "https://example.com",
    "HTTP://EXAMPLE.COM:80",
    "HTTPS://Example.COM:443/",
    "https://api.local:8443",
    "http://127.0.0.1:8080",
    "http://[::1]:8080",
    "http://[::1]",
    "https://user:pass@example.com",
    "http://example.com/path",
    "http://example.com:99999",
    "http://example.com:",
    "ftp://example.com",
];

const PREFIXES: &[&str] = &[
    "x-forwarded-",
    "X-FoRwArDeD-",
    "proxy-",
    "x-internal-",
    "",
    "bad header",
    "x-bad\r\n",
];

const EXACT_DENIED: &[&str] = &["x-denied", "x-secret-token", "forwarded", "x-custom-host"];

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // 1. Raw UTF-8 origin and request URI validation.
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Some((origin, req_uri)) = raw.split_once('\n') {
            check_origin_policy_invariants(origin.trim(), req_uri.trim());
        } else {
            check_origin_policy_invariants(raw, raw);
            check_origin_policy_invariants("https://example.com", raw);
        }
    }

    // 2. Structure-aware origin comparison, denied-header prefix matching, and size limits.
    let mut u = Unstructured::new(data);

    let origin = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        u.arbitrary::<String>()
            .unwrap_or_default()
            .chars()
            .take(128)
            .collect()
    } else {
        ORIGINS[u.int_in_range(0..=(ORIGINS.len() - 1)).unwrap_or(0)].to_owned()
    };
    let req_uri = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        u.arbitrary::<String>()
            .unwrap_or_default()
            .chars()
            .take(128)
            .collect()
    } else {
        let base = ORIGINS[u.int_in_range(0..=(ORIGINS.len() - 1)).unwrap_or(0)];
        let suffix = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => "",
            1 => "/",
            2 => "/v1/resource?a=1",
            _ => "/../escape",
        };
        format!("{base}{suffix}")
    };
    check_origin_policy_invariants(&origin, &req_uri);

    let exact_count = u.int_in_range(0..=3).unwrap_or(1);
    let mut denied_exact = Vec::with_capacity(exact_count);
    for _ in 0..exact_count {
        let idx = u.int_in_range(0..=(EXACT_DENIED.len() - 1)).unwrap_or(0);
        if let Ok(name) = HeaderName::from_bytes(EXACT_DENIED[idx].as_bytes()) {
            denied_exact.push(name);
        }
    }

    let prefix_count = u.int_in_range(0..=3).unwrap_or(1);
    let mut denied_prefixes = Vec::with_capacity(prefix_count);
    for _ in 0..prefix_count {
        let idx = u.int_in_range(0..=(PREFIXES.len() - 1)).unwrap_or(0);
        denied_prefixes.push(PREFIXES[idx]);
    }

    let mut headers = HeaderMap::new();
    let header_count = u.int_in_range(0..=8).unwrap_or(2);
    for _ in 0..header_count {
        match u.int_in_range(0..=7).unwrap_or(0) {
            0 => {
                headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer guest"));
            }
            1 => {
                headers.insert(COOKIE, HeaderValue::from_static("sid=1"));
            }
            2 => {
                headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic abc"));
            }
            3 => {
                headers.insert(HOST, HeaderValue::from_static("evil.example"));
            }
            4 => {
                let cl: u64 = u.arbitrary().unwrap_or(0);
                if let Ok(val) = HeaderValue::from_str(&cl.to_string()) {
                    headers.insert(CONTENT_LENGTH, val);
                }
            }
            5 => {
                headers.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
            }
            6 => {
                headers.insert("x-forwardedness", HeaderValue::from_static("allowed"));
            }
            _ => {
                let raw_name: Vec<u8> = u.arbitrary().unwrap_or_default();
                let raw_val: Vec<u8> = u.arbitrary().unwrap_or_default();
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(&raw_name[..raw_name.len().min(32)]),
                    HeaderValue::from_bytes(&raw_val[..raw_val.len().min(64)]),
                ) {
                    headers.append(name, val);
                }
            }
        }
    }

    let header_limit = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => 0,
        1 => 32,
        2 => u.int_in_range(0..=4096).unwrap_or(256),
        _ => usize::MAX,
    };
    let body_limit = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => 0,
        1 => 1024,
        2 => u.arbitrary().unwrap_or(64),
        _ => u64::MAX,
    };
    let hint_lower: u64 = u.arbitrary().unwrap_or(0);
    let hint_upper: Option<u64> = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.arbitrary().unwrap_or(hint_lower));

    check_header_and_limit_invariants(
        &denied_exact,
        &denied_prefixes,
        &headers,
        header_limit,
        body_limit,
        hint_lower,
        hint_upper,
    );
});
