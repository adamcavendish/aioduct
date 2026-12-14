#![no_main]

use std::collections::HashSet;

use aioduct::cookie::{Cookie, CookieJar, SameSite};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{COOKIE, HeaderValue, SET_COOKIE};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_RAW_HEADERS: usize = 16;
const MAX_STRUCTURED_COOKIES: usize = 6;

const NAME_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
const VALUE_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:/= ";
const PATH_SEG_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";

const RAW_CONTEXTS: &[(&str, &str, Option<&str>)] = &[
    ("example.com", "/", Some("sub.example.com")),
    ("EXAMPLE.COM", "/app/page?x=1#frag", Some("sub.example.com")),
    (
        "sub.example.com",
        "/api/v1/items",
        Some("a.sub.example.com"),
    ),
    ("127.0.0.1", "/local", None),
    ("[::1]", "/", None),
];

const EXPIRES_SAMPLES: &[&str] = &[
    "Wed, 01 Jan 2020 00:00:00 GMT",
    "Wed, 01 Jan 2099 00:00:00 GMT",
    "Sunday, 06-Nov-94 08:49:37 GMT",
    "Monday, 01-Jan-69 00:00:00 GMT",
    "Thursday, 01-Jan-70 00:00:01 GMT",
    "Sun Nov  6 08:49:37 1994",
    "Thu Jan  1 00:00:00 2099",
    "01 jan 2020 00:00:00 UTC",
    "Wed, 01 January 2099 00:00:00 EST",
    "Wed,01/Jan/2020 8:5:3",
    "Mon, 01 Jan 1601 00:00:00 GMT",
    "Sun, 31 Dec 1600 23:59:59 GMT",
    "Sun, 06 Nov 2020 08:49:60 GMT",
    "not a date",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_cookies(data);
    fuzz_structured_cookies(data);
});

fn fuzz_raw_cookies(data: &[u8]) {
    let mut multi = HeaderMap::new();
    for line in data.split(|byte| *byte == b'\n').take(MAX_RAW_HEADERS) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(SET_COOKIE, value);
        }
    }
    exercise_raw_headers(&multi);

    if let Ok(value) = HeaderValue::from_bytes(data) {
        let mut single = HeaderMap::new();
        single.append(SET_COOKIE, value);
        exercise_raw_headers(&single);
    }
}

fn exercise_raw_headers(headers: &HeaderMap) {
    for &(domain, request_path, subdomain) in RAW_CONTEXTS {
        let jar = CookieJar::new();
        jar.store_from_response(domain, request_path, headers);

        let canonical_domain = domain.to_ascii_lowercase();
        let stored = jar.cookies();
        for cookie in &stored {
            assert_stored_cookie_invariants(cookie, &canonical_domain);
        }

        let non_secure_pairs: HashSet<String> = stored
            .iter()
            .filter(|c| !c.secure())
            .map(format_pair)
            .collect();
        let samesite_none_pairs: HashSet<String> = stored
            .iter()
            .filter(|c| c.same_site() == Some(&SameSite::None))
            .map(format_pair)
            .collect();

        // Insecure same-site request: Secure cookies must never be emitted.
        let mut http_req = HeaderMap::new();
        jar.apply_to_request(domain, false, request_path, Some(domain), &mut http_req);
        assert!(http_req.get_all(COOKIE).iter().count() <= 1);
        if let Some(val) = http_req.get(COOKIE) {
            let s = val.to_str().expect("emitted Cookie header must be ASCII");
            for pair in s.split("; ") {
                assert!(
                    non_secure_pairs.contains(pair),
                    "Secure cookie leaked over insecure HTTP: {pair:?}"
                );
            }
        }

        // Secure same-site request (with uppercase domain to check case-insensitivity).
        let upper_domain = domain.to_ascii_uppercase();
        let mut https_req = HeaderMap::new();
        jar.apply_to_request(
            &upper_domain,
            true,
            request_path,
            Some(&upper_domain),
            &mut https_req,
        );
        assert!(https_req.get_all(COOKIE).iter().count() <= 1);

        // Cross-site insecure request: SameSite=None requires Secure, so nothing can match.
        let mut cross_http = HeaderMap::new();
        jar.apply_to_request(
            domain,
            false,
            request_path,
            Some("other.test"),
            &mut cross_http,
        );
        assert!(
            cross_http.get(COOKIE).is_none(),
            "no cookie may be sent cross-site over insecure HTTP"
        );

        // Cross-site secure request: only SameSite=None cookies may be emitted.
        let mut cross_https = HeaderMap::new();
        jar.apply_to_request(
            domain,
            true,
            request_path,
            Some("other.test"),
            &mut cross_https,
        );
        assert!(cross_https.get_all(COOKIE).iter().count() <= 1);
        if let Some(val) = cross_https.get(COOKIE) {
            let s = val.to_str().expect("emitted Cookie header must be ASCII");
            for pair in s.split("; ") {
                assert!(
                    samesite_none_pairs.contains(pair),
                    "non-SameSite=None cookie leaked cross-site: {pair:?}"
                );
            }
        }

        // Subdomain request: __Host- cookies are host-only and must never leak to subdomains.
        if let Some(sub) = subdomain {
            let mut sub_req = HeaderMap::new();
            jar.apply_to_request(sub, true, "/", None, &mut sub_req);
            assert!(sub_req.get_all(COOKIE).iter().count() <= 1);
            if let Some(val) = sub_req.get(COOKIE) {
                let s = val.to_str().expect("emitted Cookie header must be ASCII");
                for pair in s.split("; ") {
                    let name = pair.split('=').next().unwrap_or("");
                    assert!(
                        !starts_with_ignore_ascii_case(name, "__Host-"),
                        "__Host- cookie leaked from {domain} to subdomain {sub}: {pair:?}"
                    );
                }
            }
        }

        // Pre-existing manual Cookie header(s) must be preserved in a single merged header.
        let mut merged_req = HeaderMap::new();
        merged_req.append(COOKIE, HeaderValue::from_static("manual=1"));
        jar.apply_to_request(domain, true, request_path, None, &mut merged_req);
        assert_eq!(merged_req.get_all(COOKIE).iter().count(), 1);
        let merged = merged_req
            .get(COOKIE)
            .expect("manual Cookie header must remain present")
            .to_str()
            .expect("merged Cookie header must be ASCII");
        assert!(
            merged == "manual=1" || merged.starts_with("manual=1; "),
            "manual Cookie header lost or malformed after merge: {merged:?}"
        );
    }
}

fn assert_stored_cookie_invariants(cookie: &Cookie, canonical_request_domain: &str) {
    assert!(
        !cookie.name().is_empty(),
        "stored cookie name must not be empty"
    );
    assert!(
        !has_forbidden_ctl(cookie.name()) && !has_forbidden_ctl(cookie.value()),
        "stored cookie must not contain forbidden CTLs: {:?}={:?}",
        cookie.name(),
        cookie.value()
    );
    assert!(
        cookie.path().starts_with('/'),
        "stored cookie path must start with '/': {:?}",
        cookie.path()
    );
    if let Some(d) = cookie.domain() {
        assert_eq!(
            d,
            d.to_ascii_lowercase(),
            "stored cookie domain must be canonicalized to ASCII lowercase"
        );
    }
    if cookie.same_site() == Some(&SameSite::None) {
        assert!(
            cookie.secure(),
            "SameSite=None cookie must have Secure flag set"
        );
    }
    if starts_with_ignore_ascii_case(cookie.name(), "__Secure-") {
        assert!(
            cookie.secure(),
            "__Secure- cookie must have Secure flag set: {:?}",
            cookie.name()
        );
    }
    if starts_with_ignore_ascii_case(cookie.name(), "__Host-") {
        assert!(
            cookie.secure(),
            "__Host- cookie must have Secure flag set: {:?}",
            cookie.name()
        );
        assert_eq!(
            cookie.path(),
            "/",
            "__Host- cookie must have Path=/: {:?}",
            cookie.name()
        );
        assert_eq!(
            cookie.domain(),
            Some(canonical_request_domain),
            "__Host- cookie must be host-only on {canonical_request_domain}: {:?}",
            cookie.name()
        );
    }
}

fn fuzz_structured_cookies(data: &[u8]) {
    let mut u = Unstructured::new(data);

    exercise_structured_parsing(&mut u);
    exercise_path_ordering(&mut u);
    exercise_ip_isolation(&mut u);
    exercise_max_age_deletion(&mut u);
}

fn exercise_structured_parsing(u: &mut Unstructured<'_>) {
    let Ok(count) = u.int_in_range(1..=MAX_STRUCTURED_COOKIES) else {
        return;
    };

    let mut headers = HeaderMap::new();
    for _ in 0..count {
        let Ok(raw) = gen_set_cookie_header(u) else {
            return;
        };
        if let Ok(hv) = HeaderValue::from_str(&raw) {
            headers.append(SET_COOKIE, hv);
        }
    }

    let jar = CookieJar::new();
    jar.store_from_response("Sub.Example.COM", "/app/item?k=/x/y", &headers);

    for cookie in jar.cookies() {
        assert_stored_cookie_invariants(&cookie, "sub.example.com");
    }

    // Case-insensitive host canonicalization: lowercase vs uppercase requests must match identically.
    let mut lower_req = HeaderMap::new();
    jar.apply_to_request(
        "sub.example.com",
        true,
        "/app/item?k=1",
        Some("sub.example.com"),
        &mut lower_req,
    );
    let mut upper_req = HeaderMap::new();
    jar.apply_to_request(
        "SUB.EXAMPLE.COM",
        true,
        "/app/item?k=1",
        Some("SUB.EXAMPLE.COM"),
        &mut upper_req,
    );
    assert_eq!(
        lower_req.get(COOKIE),
        upper_req.get(COOKIE),
        "case-insensitive host lookup must yield identical Cookie headers"
    );
}

fn exercise_path_ordering(u: &mut Unstructured<'_>) {
    let Ok(seg1) = gen_string(u, PATH_SEG_ALPHABET, 1..=6) else {
        return;
    };
    let Ok(seg2) = gen_string(u, PATH_SEG_ALPHABET, 1..=6) else {
        return;
    };
    let Ok(v1) = gen_string(u, NAME_ALPHABET, 1..=8) else {
        return;
    };
    let Ok(v2) = gen_string(u, NAME_ALPHABET, 1..=8) else {
        return;
    };

    let p_root = "/".to_owned();
    let p_mid = format!("/{seg1}");
    let p_deep = format!("/{seg1}/{seg2}");

    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    for raw in [
        format!("c_first={v1}; Path={p_root}"),
        format!("c_deep=deep; Path={p_deep}"),
        format!("c_second=second; Path={p_root}"),
        format!("c_mid=mid; Path={p_mid}"),
    ] {
        let Ok(hv) = HeaderValue::from_str(&raw) else {
            return;
        };
        headers.append(SET_COOKIE, hv);
    }
    jar.store_from_response("example.com", "/", &headers);

    // Updating c_first must preserve its original creation order before c_second.
    let mut update = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&format!("c_first={v2}; Path={p_root}")) {
        update.append(SET_COOKIE, hv);
        jar.store_from_response("EXAMPLE.COM", "/", &update);
    }

    let mut req = HeaderMap::new();
    let target = format!("{p_deep}/leaf?query=1");
    jar.apply_to_request("example.com", true, &target, Some("example.com"), &mut req);
    let emitted = req
        .get(COOKIE)
        .expect("all four path-matching cookies must be emitted")
        .to_str()
        .expect("Cookie header must be ASCII");
    let expected = format!("c_deep=deep; c_mid=mid; c_first={v2}; c_second=second");
    assert_eq!(
        emitted, expected,
        "RFC 6265 §5.4 Step 2 ordering mismatch (longest path then creation order)"
    );
}

fn exercise_ip_isolation(u: &mut Unstructured<'_>) {
    let Ok(val) = gen_string(u, NAME_ALPHABET, 1..=8) else {
        return;
    };

    // IPv4 and IPv6 literals must reject Domain suffix matches.
    let jar = CookieJar::new();
    let mut bad_v4 = HeaderMap::new();
    for raw in [
        format!("a={val}; Domain=0.0.1"),
        format!("b={val}; Domain=1"),
    ] {
        if let Ok(hv) = HeaderValue::from_str(&raw) {
            bad_v4.append(SET_COOKIE, hv);
        }
    }
    jar.store_from_response("127.0.0.1", "/", &bad_v4);
    assert!(
        jar.cookies().is_empty(),
        "IPv4 literal must never accept suffix Domain cookies"
    );

    let mut bad_v6 = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&format!("c={val}; Domain=0.2.1]")) {
        bad_v6.append(SET_COOKIE, hv);
    }
    jar.store_from_response("[::ffff:192.0.2.1]", "/", &bad_v6);
    assert!(
        jar.cookies().is_empty(),
        "IPv6 literal must never accept suffix Domain cookies"
    );

    // Distinct IPv4 hosts sharing the last two octets must be treated as cross-site.
    let mut strict = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&format!("s={val}; SameSite=Strict")) {
        strict.append(SET_COOKIE, hv);
    }
    jar.store_from_response("127.0.0.1", "/", &strict);

    let mut cross_ip = HeaderMap::new();
    jar.apply_to_request("127.0.0.1", false, "/", Some("10.0.0.1"), &mut cross_ip);
    assert!(
        cross_ip.get(COOKIE).is_none(),
        "distinct IPv4 addresses must not be treated as same-site"
    );

    let mut same_ip = HeaderMap::new();
    jar.apply_to_request("127.0.0.1", false, "/", Some("127.0.0.1"), &mut same_ip);
    assert_eq!(
        same_ip.get(COOKIE).and_then(|v| v.to_str().ok()),
        Some(format!("s={val}").as_str())
    );
}

fn exercise_max_age_deletion(u: &mut Unstructured<'_>) {
    let Ok(suffix) = gen_string(u, NAME_ALPHABET, 1..=10) else {
        return;
    };
    let name = format!("k_{suffix}");
    let Ok(val) = gen_string(u, NAME_ALPHABET, 1..=10) else {
        return;
    };
    let delete_age = match u.int_in_range(0..=3) {
        Ok(0) => "0",
        Ok(1) => "-0",
        Ok(2) => "-1",
        _ => "-99999999999999999999999999",
    };
    let pad = if u.arbitrary::<bool>().unwrap_or(false) {
        " "
    } else {
        ""
    };

    let jar = CookieJar::new();
    let mut set_headers = HeaderMap::new();
    let Ok(set_hv) = HeaderValue::from_str(&format!("{name}={val}; Path=/app; Max-Age=3600"))
    else {
        return;
    };
    set_headers.append(SET_COOKIE, set_hv);
    jar.store_from_response("example.com", "/", &set_headers);
    assert_eq!(jar.cookies().len(), 1);

    // Max-Age <= 0 must delete the cookie even when paired with a far-future Expires.
    let mut del_headers = HeaderMap::new();
    let del_raw = format!(
        "{name}=; Path{pad}={pad}/app; Expires=Wed, 01 Jan 2099 00:00:00 GMT; Max-Age{pad}={pad}{delete_age}"
    );
    let Ok(del_hv) = HeaderValue::from_str(&del_raw) else {
        return;
    };
    del_headers.append(SET_COOKIE, del_hv);
    jar.store_from_response("EXAMPLE.COM", "/", &del_headers);

    assert!(
        jar.cookies().is_empty(),
        "Max-Age={delete_age} must delete existing cookie"
    );
    let mut req = HeaderMap::new();
    jar.apply_to_request("example.com", true, "/app", None, &mut req);
    assert!(req.get(COOKIE).is_none());
}

fn gen_set_cookie_header(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let prefix = match u.int_in_range(0..=5)? {
        0 => "__Host-",
        1 => "__host-",
        2 => "__Secure-",
        3 => "__SECURE-",
        _ => "",
    };
    let base_name = gen_string(u, NAME_ALPHABET, 1..=10)?;
    let value = gen_string(u, VALUE_ALPHABET, 0..=16)?;
    let wsp = if u.arbitrary::<bool>()? { " " } else { "" };

    let mut out = format!("{wsp}{prefix}{base_name}{wsp}={wsp}{value}{wsp}");

    if u.arbitrary::<bool>()? {
        let domain = match u.int_in_range(0..=7)? {
            0 => "example.com",
            1 => ".example.com",
            2 => "EXAMPLE.COM",
            3 => "sub.example.com",
            4 => "",
            5 => ".",
            6 => "..example.com",
            _ => "evil.test",
        };
        out.push_str(&format!("; Domain{wsp}={wsp}{domain}"));
    }

    if u.arbitrary::<bool>()? {
        let path = match u.int_in_range(0..=5)? {
            0 => "/",
            1 => "/app",
            2 => "/app/item",
            3 => "/other",
            4 => "relative",
            _ => "",
        };
        out.push_str(&format!("; Path{wsp}={wsp}{path}"));
    }

    if u.arbitrary::<bool>()? {
        let ma = match u.int_in_range(0..=6)? {
            0 => "3600",
            1 => "0",
            2 => "-1",
            3 => "+10",
            4 => "-",
            5 => "999999999999999999999999999",
            _ => "invalid",
        };
        out.push_str(&format!("; Max-Age{wsp}={wsp}{ma}"));
    }

    if u.arbitrary::<bool>()? {
        let idx = u.int_in_range(0..=EXPIRES_SAMPLES.len() - 1)?;
        out.push_str(&format!("; Expires{wsp}={wsp}{}", EXPIRES_SAMPLES[idx]));
    }

    if u.arbitrary::<bool>()? {
        if u.arbitrary::<bool>()? {
            out.push_str("; Secure=1");
        } else {
            out.push_str("; Secure");
        }
    }

    if u.arbitrary::<bool>()? {
        if u.arbitrary::<bool>()? {
            out.push_str("; HttpOnly=true");
        } else {
            out.push_str("; HttpOnly");
        }
    }

    if u.arbitrary::<bool>()? {
        let ss = match u.int_in_range(0..=4)? {
            0 => "Strict",
            1 => "Lax",
            2 => "None",
            3 => "none",
            _ => "Invalid",
        };
        out.push_str(&format!("; SameSite{wsp}={wsp}{ss}"));
    }

    Ok(out)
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

fn format_pair(cookie: &Cookie) -> String {
    format!("{}={}", cookie.name(), cookie.value())
}

fn has_forbidden_ctl(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F))
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}
