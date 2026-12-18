#![no_main]

use aioduct::__fuzz::proxy_credential::check_basic_auth_invariants;
use aioduct::__fuzz::proxy_routing::{FuzzProxyProtocolHint, check_proxy_url_and_routing};
use arbitrary::Unstructured;
use http::Uri;
use libfuzzer_sys::fuzz_target;

const SCHEMES: &[&str] = &[
    "",
    "http://",
    "https://",
    "HTTP://",
    "HTTPS://",
    "socks4://",
    "socks4a://",
    "socks5://",
    "socks5h://",
    "ftp://",
];

const USERINFOS: &[&str] = &[
    "",
    "alice:supersecretpass@",
    "user%3Aname:p%40ssword1234@",
    "onlyuser@",
    ":emptyuserpass1234@",
    "bad:pass:extra1234@",
];

const HOSTS: &[&str] = &[
    "proxy.example",
    "PROXY.EXAMPLE",
    "127.0.0.1",
    "[::1]",
    "[2001:db8::1]",
    "localhost",
];

const PORTS: &[&str] = &[
    "", ":80", ":443", ":1080", ":8080", ":0", ":65535", ":99999", ":",
];

const DESTINATIONS: &[&str] = &[
    "http://example.com/resource",
    "https://example.com/secure",
    "http://example.com:8080/api",
    "https://[::1]:8443/v1",
    "http://user:pass@example.com/forbidden-userinfo",
    "ftp://example.com/unsupported-scheme",
    "http://localhost/local",
];

const NO_PROXY_SAMPLES: &[&str] = &[
    "",
    "example.com,localhost",
    ".example.com:8080,127.0.0.1/8,[::1]/128",
    "*",
];

fn pick_hint(u: &mut Unstructured<'_>) -> FuzzProxyProtocolHint {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzProxyProtocolHint::Auto,
        1 => FuzzProxyProtocolHint::AutoHttp1,
        2 => FuzzProxyProtocolHint::Http1,
        3 => FuzzProxyProtocolHint::Http2,
        4 => FuzzProxyProtocolHint::H2c,
        5 => FuzzProxyProtocolHint::AdaptiveH2c,
        _ => FuzzProxyProtocolHint::Http3,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // 1. Raw UTF-8 inputs for Basic auth credential validation and proxy URL parsing.
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Some((user, pass)) = raw.split_once(':') {
            check_basic_auth_invariants(user, pass);
        } else if let Some((user, pass)) = raw.split_once('\n') {
            check_basic_auth_invariants(user, pass);
        } else {
            check_basic_auth_invariants(raw, "secret-pass-1234");
            check_basic_auth_invariants("alice", raw);
        }

        let http_dest = Uri::from_static("http://example.com/path");
        let https_dest = Uri::from_static("https://example.com/secure");
        check_proxy_url_and_routing(
            raw,
            &http_dest,
            Some(raw),
            FuzzProxyProtocolHint::Auto,
            None,
        );
        check_proxy_url_and_routing(
            raw,
            &https_dest,
            None,
            FuzzProxyProtocolHint::AdaptiveH2c,
            None,
        );
    }

    // 2. Structure-aware credential validation, proxy URL parsing, and dispatch planning.
    let mut u = Unstructured::new(data);

    let user: String = u
        .arbitrary::<String>()
        .unwrap_or_default()
        .chars()
        .take(64)
        .collect();
    let pass: String = u
        .arbitrary::<String>()
        .unwrap_or_default()
        .chars()
        .take(64)
        .collect();
    check_basic_auth_invariants(&user, &pass);

    let scheme = SCHEMES[u.int_in_range(0..=(SCHEMES.len() - 1)).unwrap_or(0)];
    let userinfo = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        format!("{user}:{pass}@")
    } else {
        USERINFOS[u.int_in_range(0..=(USERINFOS.len() - 1)).unwrap_or(0)].to_owned()
    };
    let host = if u.int_in_range(0..=4).unwrap_or(0) == 0 {
        u.arbitrary::<String>()
            .unwrap_or_default()
            .chars()
            .take(48)
            .collect()
    } else {
        HOSTS[u.int_in_range(0..=(HOSTS.len() - 1)).unwrap_or(0)].to_owned()
    };
    let port = PORTS[u.int_in_range(0..=(PORTS.len() - 1)).unwrap_or(0)];
    let proxy_url = format!("{scheme}{userinfo}{host}{port}");

    let dest_uri = if u.int_in_range(0..=4).unwrap_or(0) == 0 {
        let raw_dest: String = u.arbitrary().unwrap_or_default();
        raw_dest
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("https://example.com/fallback"))
    } else {
        let idx = u.int_in_range(0..=(DESTINATIONS.len() - 1)).unwrap_or(0);
        DESTINATIONS[idx]
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("https://example.com/fallback"))
    };

    let no_proxy_owned: Option<String> = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => None,
        1 => {
            let idx = u
                .int_in_range(0..=(NO_PROXY_SAMPLES.len() - 1))
                .unwrap_or(0);
            Some(NO_PROXY_SAMPLES[idx].to_owned())
        }
        _ => Some(
            u.arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(64)
                .collect(),
        ),
    };

    let hint = pick_hint(&mut u);
    let cached_h2c: Option<bool> = u.arbitrary().unwrap_or(None);

    check_proxy_url_and_routing(
        &proxy_url,
        &dest_uri,
        no_proxy_owned.as_deref(),
        hint,
        cached_h2c,
    );
});
