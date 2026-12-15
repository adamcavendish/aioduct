#![no_main]

use std::time::{Duration, UNIX_EPOCH};

use aioduct::__fuzz::cache_control::{
    CacheDirectives, cache_timing, can_store_request, is_response_cacheable, parse_cache_control,
    sanitize_stored_headers, validators_match_for_freshen,
};
use arbitrary::Unstructured;
use http::header::{
    AGE, CACHE_CONTROL, CONNECTION, DATE, ETAG, EXPIRES, HeaderValue, LAST_MODIFIED,
    PROXY_AUTHORIZATION, TRANSFER_ENCODING,
};
use http::{HeaderMap, Method, StatusCode};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const TOKEN_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
const QUOTED_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 ,;=\\\"-._:/";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_cache_control(data);
    fuzz_structured_cache_control(data);
});

fn fuzz_raw_cache_control(data: &[u8]) {
    let mut single = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(data) {
        single.append(CACHE_CONTROL, value.clone());
        single.append(AGE, value.clone());
        single.append(DATE, value.clone());
        single.append(EXPIRES, value.clone());
        single.append(ETAG, value.clone());
        single.append(LAST_MODIFIED, value.clone());
        single.append(CONNECTION, value);
    }
    exercise_raw_headers(&single);

    let mut multi = HeaderMap::new();
    for line in data.split(|&b| b == b'\n').take(8) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(CACHE_CONTROL, value);
        }
    }
    exercise_raw_headers(&multi);

    // Non-UTF-8 Cache-Control must conservatively fail closed with no_store = true.
    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(
        CACHE_CONTROL,
        HeaderValue::from_bytes(b"max-age=60, \x80\xff").expect("valid obs-text HeaderValue"),
    );
    let dirs = parse_cache_control(&non_utf8);
    assert!(
        dirs.no_store,
        "non-UTF-8 Cache-Control must fail closed with no_store"
    );
    assert!(!is_response_cacheable(StatusCode::OK, &non_utf8));
    assert!(!can_store_request(&Method::GET, &non_utf8));
}

fn exercise_raw_headers(headers: &HeaderMap) {
    let dirs = parse_cache_control(headers);

    // RFC 9111 §4.2.4: must-revalidate / proxy-revalidate / s-maxage / no-cache
    // prohibit stale responses.
    if dirs.must_revalidate || dirs.no_cache {
        assert_eq!(
            dirs.stale_while_revalidate, None,
            "stale-while-revalidate must be suppressed under must_revalidate/no_cache"
        );
        assert_eq!(
            dirs.stale_if_error, None,
            "stale-if-error must be suppressed under must_revalidate/no_cache"
        );
    }

    // RFC 9111 §5.2.2.5 & §5.2.2.7: no-store and private forbid storage.
    if dirs.no_store || dirs.private {
        assert!(
            !is_response_cacheable(StatusCode::OK, headers),
            "no-store or private response must never be cacheable"
        );
    }
    if dirs.no_store {
        assert!(
            !can_store_request(&Method::GET, headers),
            "request with no-store must not be storable"
        );
        assert!(!can_store_request(&Method::HEAD, headers));
    }
    assert!(!can_store_request(&Method::POST, headers));
    assert!(!is_response_cacheable(
        StatusCode::INTERNAL_SERVER_ERROR,
        headers
    ));

    let now = UNIX_EPOCH + Duration::from_secs(1_780_000_000);
    let _ = cache_timing(headers, dirs.max_age, now);
    let _ = validators_match_for_freshen(headers, headers);

    let mut with_hop = headers.clone();
    with_hop.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    with_hop.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic abc"));
    let sanitized = sanitize_stored_headers(&with_hop);
    assert!(!sanitized.contains_key(CONNECTION));
    assert!(!sanitized.contains_key(TRANSFER_ENCODING));
    assert!(!sanitized.contains_key(PROXY_AUTHORIZATION));
}

fn fuzz_structured_cache_control(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(has_max_age) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(max_age_kind) = u.int_in_range(0u8..=3) else {
        return;
    };
    let Ok(max_age_secs) = u.int_in_range(0u64..=86_400) else {
        return;
    };
    let Ok(has_s_maxage) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(s_maxage_secs) = u.int_in_range(0u64..=86_400) else {
        return;
    };
    let Ok(has_no_store) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_private) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_no_cache) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(no_cache_qualified) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_must_revalidate) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_proxy_revalidate) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_swr) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(swr_secs) = u.int_in_range(0u64..=3600) else {
        return;
    };
    let Ok(has_sie) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(sie_secs) = u.int_in_range(0u64..=3600) else {
        return;
    };
    let Ok(quote_nums) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(ext_count) = u.int_in_range(0usize..=3) else {
        return;
    };

    let mut parts: Vec<String> = Vec::new();
    let mut expected = CacheDirectives::default();

    if has_max_age {
        let name = if u.arbitrary::<bool>().unwrap_or(false) {
            "MAX-AGE"
        } else {
            "max-age"
        };
        let (raw_val, exp_dur) = match max_age_kind {
            0 => (max_age_secs.to_string(), Duration::from_secs(max_age_secs)),
            1 => (
                "99999999999999999999999999".to_owned(),
                Duration::from_secs(u64::MAX),
            ),
            2 => ("invalid".to_owned(), Duration::ZERO),
            _ => ("0".to_owned(), Duration::ZERO),
        };
        let formatted = format_val(&raw_val, quote_nums);
        parts.push(format!("{name}={formatted}"));
        expected.max_age = Some(exp_dur);
    }

    if has_s_maxage {
        let name = if u.arbitrary::<bool>().unwrap_or(false) {
            "S-MAXAGE"
        } else {
            "s-maxage"
        };
        let formatted = format_val(&s_maxage_secs.to_string(), quote_nums);
        parts.push(format!("{name}={formatted}"));
        expected.max_age = Some(Duration::from_secs(s_maxage_secs));
        expected.must_revalidate = true;
    }

    if has_no_store {
        parts.push(if u.arbitrary::<bool>().unwrap_or(false) {
            "NO-STORE".to_owned()
        } else {
            "no-store".to_owned()
        });
        expected.no_store = true;
    }

    if has_private {
        parts.push(if u.arbitrary::<bool>().unwrap_or(false) {
            "PRIVATE=\"Set-Cookie\"".to_owned()
        } else {
            "private".to_owned()
        });
        expected.private = true;
    }

    if has_no_cache {
        if no_cache_qualified {
            parts.push("no-cache=\"Set-Cookie, Authorization\"".to_owned());
        } else {
            parts.push("No-Cache".to_owned());
        }
        expected.no_cache = true;
    }

    if has_must_revalidate {
        parts.push("must-revalidate".to_owned());
        expected.must_revalidate = true;
    }
    if has_proxy_revalidate {
        parts.push("Proxy-Revalidate".to_owned());
        expected.must_revalidate = true;
    }

    if has_swr {
        let formatted = format_val(&swr_secs.to_string(), quote_nums);
        parts.push(format!("stale-while-revalidate={formatted}"));
        expected.stale_while_revalidate = Some(Duration::from_secs(swr_secs));
    }

    if has_sie {
        let formatted = format_val(&sie_secs.to_string(), quote_nums);
        parts.push(format!("stale-if-error={formatted}"));
        expected.stale_if_error = Some(Duration::from_secs(sie_secs));
    }

    // Add unknown extension directives, including quoted commas containing deceptive keywords.
    for idx in 0..ext_count {
        let Ok(raw_name) = gen_string(&mut u, TOKEN_ALPHABET, 1..=8) else {
            return;
        };
        let name = format!("x-ext-{idx}-{raw_name}");
        match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => parts.push(name),
            1 => {
                let Ok(val) = gen_string(&mut u, TOKEN_ALPHABET, 1..=10) else {
                    return;
                };
                parts.push(format!("{name}={val}"));
            }
            _ => {
                let Ok(val) = gen_string(&mut u, QUOTED_ALPHABET, 0..=20) else {
                    return;
                };
                let deceptive = format!("no-store, private, max-age=0, {val}");
                parts.push(format!("{name}=\"{}\"", escape_quoted(&deceptive)));
            }
        }
    }

    if expected.must_revalidate || expected.no_cache {
        expected.stale_while_revalidate = None;
        expected.stale_if_error = None;
    }

    if !parts.is_empty() {
        let rotate_by = u.int_in_range(0usize..=parts.len() - 1).unwrap_or(0);
        parts.rotate_left(rotate_by);
    }

    // Single comma-separated header vs multiple separate Cache-Control header lines.
    let single_str = if u.arbitrary::<bool>().unwrap_or(false) {
        format!(", {}, ", parts.join(" , , "))
    } else {
        parts.join(", ")
    };
    let Ok(single_val) = HeaderValue::from_str(&single_str) else {
        return;
    };
    let mut single_headers = HeaderMap::new();
    single_headers.append(CACHE_CONTROL, single_val);

    let mut multi_headers = HeaderMap::new();
    for part in &parts {
        let Ok(val) = HeaderValue::from_str(part) else {
            return;
        };
        multi_headers.append(CACHE_CONTROL, val);
    }

    let parsed_single = parse_cache_control(&single_headers);
    let parsed_multi = parse_cache_control(&multi_headers);

    assert_eq!(
        parsed_single, expected,
        "single-header Cache-Control mismatch for {single_str:?}"
    );
    assert_eq!(
        parsed_multi, expected,
        "multi-header Cache-Control mismatch for {parts:?}"
    );

    // Check response cacheability and request storability match parsed directives.
    let expected_cacheable = !expected.no_store && !expected.private && expected.max_age.is_some();
    assert_eq!(
        is_response_cacheable(StatusCode::OK, &single_headers),
        expected_cacheable
    );
    assert_eq!(
        can_store_request(&Method::GET, &single_headers),
        !expected.no_store
    );

    // Malformed unclosed quote MUST always fail closed with no_store = true.
    let mut malformed = single_headers;
    malformed.append(
        CACHE_CONTROL,
        HeaderValue::from_static("x-broken=\"unclosed, max-age=3600"),
    );
    let parsed_malformed = parse_cache_control(&malformed);
    assert!(
        parsed_malformed.no_store,
        "unclosed quote in Cache-Control must force no_store = true"
    );
    assert!(!is_response_cacheable(StatusCode::OK, &malformed));
}

fn format_val(raw: &str, quoted: bool) -> String {
    if quoted {
        format!("\"{raw}\"")
    } else {
        raw.to_owned()
    }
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
