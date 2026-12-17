#![no_main]

use aioduct::__fuzz::forward::{
    FuzzHookMutation, FuzzProtocolHint, check_forward_dispatch_pipeline,
    check_request_target_and_scheme,
};
use aioduct::Protocol;
use arbitrary::Unstructured;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Uri, Version};
use libfuzzer_sys::fuzz_target;

const URIS: &[&str] = &[
    "/",
    "/api/v1/users?active=true",
    "*",
    "*?bad=1",
    "target.example:443",
    "target.example",
    "http://downstream.test/resource?q=1",
    "https://downstream.test:8443/tunnel",
    "http://downstream.test*",
    "http://user@downstream.test/secret",
    "http://[::1]:8080/ipv6",
    "ftp://downstream.test/file",
];

const UPSTREAMS: &[&str] = &[
    "http://127.0.0.1:8080",
    "http://127.0.0.1:8080/base/v1",
    "https://upstream.example:8443",
    "https://upstream.example:8443/api/",
    "http://[::1]:9000/v2",
    "ftp://upstream.example/bad",
];

const PROTOCOLS: &[&str] = &[
    "websocket",
    "connect-udp",
    "webtransport",
    "h2c",
    "two words",
    "",
    "bad;token",
];

const HEADER_NAMES: &[&str] = &[
    "host",
    "connection",
    "upgrade",
    "te",
    "http2-settings",
    "trailer",
    "content-length",
    "transfer-encoding",
    "authorization",
    "cookie",
    "x-hop-secret",
    "x-custom",
];

const HEADER_VALUES: &[&str] = &[
    "downstream.test",
    "downstream.test:8443",
    "target.example:443",
    "target.example",
    "upgrade",
    "upgrade, host",
    "te",
    "trailers",
    "gzip",
    "websocket",
    "h2c",
    "AAMAAABkAAQAAP__",
    "x-checksum",
    "5",
    "chunked",
    "Bearer secret",
    "",
];

fn pick_method(u: &mut Unstructured<'_>) -> Method {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => Method::GET,
        1 => Method::POST,
        2 => Method::HEAD,
        3 => Method::OPTIONS,
        4 => Method::CONNECT,
        _ => Method::PUT,
    }
}

fn pick_version(u: &mut Unstructured<'_>) -> Version {
    match u.int_in_range(0..=4).unwrap_or(1) {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        3 => Version::HTTP_3,
        _ => Version::HTTP_09,
    }
}

fn pick_hint(u: &mut Unstructured<'_>) -> FuzzProtocolHint {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzProtocolHint::Auto,
        1 => FuzzProtocolHint::AutoHttp1,
        2 => FuzzProtocolHint::Http1,
        3 => FuzzProtocolHint::Http2,
        4 => FuzzProtocolHint::H2c,
        5 => FuzzProtocolHint::AdaptiveH2c,
        _ => FuzzProtocolHint::Http3,
    }
}

fn pick_uri(u: &mut Unstructured<'_>, table: &[&str]) -> Uri {
    if u.arbitrary::<bool>().unwrap_or(true) {
        let idx = u.int_in_range(0..=(table.len() - 1)).unwrap_or(0);
        table[idx].parse().unwrap_or_else(|_| Uri::from_static("/"))
    } else {
        let raw: String = u.arbitrary().unwrap_or_default();
        raw.parse().unwrap_or_else(|_| Uri::from_static("/"))
    }
}

fn pick_protocol(u: &mut Unstructured<'_>) -> Option<Protocol> {
    if !u.arbitrary::<bool>().unwrap_or(false) {
        return None;
    }
    let idx = u.int_in_range(0..=(PROTOCOLS.len() - 1)).unwrap_or(0);
    Some(Protocol::from_static(PROTOCOLS[idx]))
}

fn build_headers(u: &mut Unstructured<'_>, max: usize) -> HeaderMap {
    let mut map = HeaderMap::new();
    let count = u.int_in_range(0..=max).unwrap_or(0);
    for _ in 0..count {
        let name_idx = u.int_in_range(0..=(HEADER_NAMES.len() - 1)).unwrap_or(0);
        let name = HeaderName::from_static(HEADER_NAMES[name_idx]);
        let value = if u.arbitrary::<bool>().unwrap_or(true) {
            let idx = u.int_in_range(0..=(HEADER_VALUES.len() - 1)).unwrap_or(0);
            HeaderValue::from_static(HEADER_VALUES[idx])
        } else {
            let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
            let Ok(v) = HeaderValue::from_bytes(&raw[..raw.len().min(64)]) else {
                continue;
            };
            v
        };
        map.append(name, value);
    }
    map
}

fn pick_header_name_list(u: &mut Unstructured<'_>, max: usize) -> Vec<HeaderName> {
    let count = u.int_in_range(0..=max).unwrap_or(0);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let idx = u.int_in_range(0..=(HEADER_NAMES.len() - 1)).unwrap_or(0);
        out.push(HeaderName::from_static(HEADER_NAMES[idx]));
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // Raw URI probe against request_target & scheme helpers.
    if let Ok(raw_str) = std::str::from_utf8(data)
        && let Ok(uri) = raw_str.trim().parse::<Uri>()
    {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::HOST,
            HeaderValue::from_static("downstream.test"),
        );
        check_request_target_and_scheme(
            Method::GET,
            Version::HTTP_11,
            uri.clone(),
            h.clone(),
            None,
        );
        check_request_target_and_scheme(
            Method::OPTIONS,
            Version::HTTP_2,
            uri.clone(),
            h.clone(),
            None,
        );
        check_request_target_and_scheme(Method::CONNECT, Version::HTTP_11, uri, h, None);
    }

    // Structured full rewrite + ForwardDispatchPlan pipeline fuzzing.
    let mut u = Unstructured::new(data);
    let method = pick_method(&mut u);
    let version = pick_version(&mut u);
    let uri = pick_uri(&mut u, URIS);
    let headers = build_headers(&mut u, 8);
    let downstream_proto = pick_protocol(&mut u);

    check_request_target_and_scheme(
        method.clone(),
        version,
        uri.clone(),
        headers.clone(),
        downstream_proto.clone(),
    );

    let upstream = pick_uri(&mut u, UPSTREAMS);
    let strip_prefix = if u.arbitrary::<bool>().unwrap_or(false) {
        let prefix: String = u.arbitrary().unwrap_or_default();
        Some(prefix.chars().take(24).collect())
    } else {
        None
    };
    let preserve_host = u.arbitrary::<bool>().unwrap_or(false);
    let forward_headers = pick_header_name_list(&mut u, 3);
    let extra_headers = build_headers(&mut u, 3);
    let remove_headers = pick_header_name_list(&mut u, 3);
    let requested_hint = pick_hint(&mut u);
    let force_h1_upgrade = u.arbitrary::<bool>().unwrap_or(false);
    let allow_h3 = u.arbitrary::<bool>().unwrap_or(false);
    let allow_extended_connect = u.arbitrary::<bool>().unwrap_or(true);
    let body_is_end_stream = u.arbitrary::<bool>().unwrap_or(true);
    let deferred_version = pick_version(&mut u);

    let hook = if u.arbitrary::<bool>().unwrap_or(false) {
        Some(FuzzHookMutation {
            override_uri: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| pick_uri(&mut u, URIS)),
            override_method: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| pick_method(&mut u)),
            override_version: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| pick_version(&mut u)),
            extra_headers: build_headers(&mut u, 3),
            override_connect_protocol: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| pick_protocol(&mut u)),
        })
    } else {
        None
    };

    let _ = check_forward_dispatch_pipeline(
        method,
        version,
        uri,
        headers,
        downstream_proto,
        upstream,
        strip_prefix,
        preserve_host,
        forward_headers,
        extra_headers,
        remove_headers,
        requested_hint,
        force_h1_upgrade,
        allow_h3,
        allow_extended_connect,
        body_is_end_stream,
        hook,
        deferred_version,
    );
});
