#![no_main]

use aioduct::__fuzz::redirect::{
    referer_header_value, resolve_redirect, same_origin, strip_cross_origin_headers,
};
use arbitrary::Unstructured;
use http::Uri;
use http::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION,
};
use libfuzzer_sys::fuzz_target;

const BASES: &[&str] = &[
    "http://example.com/a/b/c?x=1",
    "https://example.com/dir/page",
    "http://EXAMPLE.COM:80/path",
    "https://example.com:443/secure",
    "https://example.com:8443/sub/item",
    "http://[::1]:8080/v1/resource",
    "http://example.com./trailing-dot",
    "http://user:pass@example.com/auth",
    "ftp://example.com/file",
];

fn assert_referer_clean(referer: &HeaderValue, is_same_origin: bool) {
    let s = referer.to_str().unwrap_or("");
    let Some((_, rest)) = s.split_once("://") else {
        panic!("Referer missing scheme separator: {s:?}");
    };
    let authority = rest.split('/').next().unwrap_or("");
    assert!(!authority.is_empty(), "Referer has empty authority: {s:?}");
    assert!(
        !authority.contains('@'),
        "Referer authority leaked userinfo: {s:?}"
    );
    assert!(
        !s.contains('?') && !s.contains('#'),
        "Referer leaked query or fragment: {s:?}"
    );
    if !is_same_origin {
        assert!(
            !rest.contains('/'),
            "cross-origin Referer leaked path: {s:?}"
        );
    }
}

fn verify_resolved_redirect(base: &Uri, location: &str, orig_frag: Option<&str>) {
    if let Ok((next_uri, next_frag)) = resolve_redirect(base, location, orig_frag) {
        assert!(
            matches!(next_uri.scheme_str(), Some("http" | "https")),
            "resolve_redirect returned non-http(s) scheme `{next_uri}` for base={base} loc={location:?}"
        );
        let authority = next_uri
            .authority()
            .expect("resolve_redirect returned URI without authority");
        assert!(
            !authority.host().is_empty(),
            "resolve_redirect returned empty host for base={base} loc={location:?}"
        );
        assert!(
            !authority.as_str().contains('@'),
            "resolve_redirect leaked userinfo into authority `{authority}` for loc={location:?}"
        );
        assert!(
            !next_uri.to_string().contains('#'),
            "resolve_redirect leaked fragment into Uri `{next_uri}`"
        );
        if !location.contains('#')
            && let Some(expected_frag) = orig_frag
        {
            assert_eq!(
                next_frag.as_deref(),
                Some(expected_frag),
                "resolve_redirect failed to inherit original fragment for loc={location:?}"
            );
        }

        // Verify same_origin symmetry and Referer sanitization on the resolved target.
        assert_eq!(
            same_origin(base, &next_uri),
            same_origin(&next_uri, base),
            "same_origin must be symmetric for {base} vs {next_uri}"
        );
        for is_same in [true, false] {
            if let Some(referer) = referer_header_value(&next_uri, is_same) {
                assert_referer_clean(&referer, is_same);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // 1. Raw Location resolution against HTTP and HTTPS bases.
    if let Ok(raw_loc) = std::str::from_utf8(data) {
        let http_base = Uri::from_static("http://example.com/a/b/c?q=1");
        let https_base = Uri::from_static("https://example.com:8443/dir/page");
        verify_resolved_redirect(&http_base, raw_loc, None);
        verify_resolved_redirect(&https_base, raw_loc, Some("section-1"));
        if let Ok(raw_uri) = raw_loc.trim().parse::<Uri>() {
            assert_eq!(
                same_origin(&http_base, &raw_uri),
                same_origin(&raw_uri, &http_base)
            );
            for is_same in [false, true] {
                if let Some(referer) = referer_header_value(&raw_uri, is_same) {
                    assert_referer_clean(&referer, is_same);
                }
            }
        }
    }

    // 2. Structured testing of same_origin, resolve_redirect, referer, and header stripping.
    let mut u = Unstructured::new(data);
    let base_idx = u.int_in_range(0..=(BASES.len() - 1)).unwrap_or(0);
    let base: Uri = BASES[base_idx].parse().unwrap();
    let other_idx = u.int_in_range(0..=(BASES.len() - 1)).unwrap_or(0);
    let other: Uri = BASES[other_idx].parse().unwrap();

    assert_eq!(same_origin(&base, &other), same_origin(&other, &base));
    if matches!(base.scheme_str(), Some("ftp")) {
        assert!(
            !same_origin(&base, &base),
            "opaque ftp origin must not compare equal to itself"
        );
    }

    let loc: String = u.arbitrary().unwrap_or_default();
    let frag: Option<String> = u.arbitrary::<bool>().unwrap_or(false).then(|| {
        let raw: String = u.arbitrary().unwrap_or_default();
        raw.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(24)
            .collect()
    });
    verify_resolved_redirect(&base, &loc, frag.as_deref());

    // 3. Cross-origin credential and sensitive-header stripping invariants.
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer top-secret"));
    headers.insert(COOKIE, HeaderValue::from_static("sid=secret"));
    headers.insert(
        PROXY_AUTHORIZATION,
        HeaderValue::from_static("Basic secret"),
    );

    let mut sensitive_val = HeaderValue::from_static("marked-sensitive");
    sensitive_val.set_sensitive(true);
    headers.insert("x-sensitive-marked", sensitive_val);
    headers.insert("x-extra-secret", HeaderValue::from_static("extra"));
    headers.insert("x-public-keep", HeaderValue::from_static("public"));

    let extra_count = u.int_in_range(0..=3).unwrap_or(0);
    let mut extra_names = vec![HeaderName::from_static("x-extra-secret")];
    for _ in 0..extra_count {
        let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
        if let Ok(name) = HeaderName::from_bytes(&raw[..raw.len().min(24)])
            && name != "x-public-keep"
        {
            headers.insert(name.clone(), HeaderValue::from_static("val"));
            extra_names.push(name);
        }
    }

    strip_cross_origin_headers(&mut headers, extra_names.iter());
    assert!(!headers.contains_key(AUTHORIZATION));
    assert!(!headers.contains_key(COOKIE));
    assert!(!headers.contains_key(PROXY_AUTHORIZATION));
    assert!(!headers.contains_key("x-sensitive-marked"));
    for name in &extra_names {
        assert!(
            !headers.contains_key(name),
            "extra sensitive header `{name}` survived strip_cross_origin_headers"
        );
    }
    assert_eq!(
        headers.get("x-public-keep").map(HeaderValue::as_bytes),
        Some(b"public".as_slice())
    );
});
