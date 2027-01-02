#![no_main]

mod driver;
mod mod_internals;
mod runtime_mock;
mod target_and_pipeline;

use aioduct::Protocol;
use arbitrary::Unstructured;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri, Version};
use libfuzzer_sys::fuzz_target;

use crate::driver::{
    FuzzDriverResponseKind, FuzzDriverScenario, check_forward_driver_local,
    check_forward_driver_send,
};
use crate::mod_internals::{FuzzModSpec, check_forward_mod_internals};
use crate::target_and_pipeline::{
    FuzzHookMutation, FuzzProtocolHint, check_forward_dispatch_pipeline,
    check_request_target_and_scheme,
};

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
    "not a uri",
];

const DOWNSTREAM_TARGETS: &[&str] = &[
    "http://downstream.test/resource?q=1",
    "http://downstream.test",
    "https://downstream.test:8443/tunnel",
    "/relative/only",
    "bad uri",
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
    "content-digest",
    "x-hop-secret",
    "x-keep",
    "x-drop",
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
    "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
    "Bearer secret",
    "",
];

const STATUSES: &[StatusCode] = &[
    StatusCode::SWITCHING_PROTOCOLS,
    StatusCode::OK,
    StatusCode::NO_CONTENT,
    StatusCode::RESET_CONTENT,
    StatusCode::NOT_MODIFIED,
    StatusCode::BAD_REQUEST,
    StatusCode::NOT_FOUND,
    StatusCode::BAD_GATEWAY,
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

fn pick_status(u: &mut Unstructured<'_>) -> StatusCode {
    let idx = u.int_in_range(0..=(STATUSES.len() - 1)).unwrap_or(1);
    STATUSES[idx]
}

fn pick_response_kind(u: &mut Unstructured<'_>) -> FuzzDriverResponseKind {
    match u.int_in_range(0..=12).unwrap_or(0) {
        0 => FuzzDriverResponseKind::OkFixed,
        1 => FuzzDriverResponseKind::OkChunkedTrailers,
        2 => FuzzDriverResponseKind::NoContent,
        3 => FuzzDriverResponseKind::NotModified,
        4 => FuzzDriverResponseKind::HeadOk,
        5 => FuzzDriverResponseKind::SwitchingProtocols,
        6 => FuzzDriverResponseKind::ConnectOk,
        7 => FuzzDriverResponseKind::MalformedWire,
        8 => FuzzDriverResponseKind::StalledHeaders,
        9 => FuzzDriverResponseKind::StalledBody,
        10 => FuzzDriverResponseKind::ImmediateEof,
        11 => FuzzDriverResponseKind::ConnectRefused,
        _ => FuzzDriverResponseKind::ReadReset,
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

fn pick_chunks(u: &mut Unstructured<'_>, max_chunks: usize) -> Vec<Bytes> {
    let count = u.int_in_range(0..=max_chunks).unwrap_or(0);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
        out.push(Bytes::copy_from_slice(&raw[..raw.len().min(64)]));
    }
    out
}

fn pick_driver_scenario(u: &mut Unstructured<'_>) -> FuzzDriverScenario {
    let method = pick_method(u);
    let path_and_query = if u.arbitrary::<bool>().unwrap_or(true) {
        let paths = [
            "/",
            "/api/users?active=true",
            "/api/items",
            "/ws",
            "/stream/data",
        ];
        let idx = u.int_in_range(0..=(paths.len() - 1)).unwrap_or(0);
        paths[idx].to_owned()
    } else {
        let raw: String = u.arbitrary().unwrap_or_default();
        raw.chars().take(48).collect()
    };
    let response_kind = pick_response_kind(u);
    let response_body = {
        let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
        Bytes::copy_from_slice(&raw[..raw.len().min(128)])
    };
    let request_body = {
        let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
        Bytes::copy_from_slice(&raw[..raw.len().min(64)])
    };
    let oneshot_request_body = u.arbitrary::<bool>().unwrap_or(false);
    let chunk_limit = u.int_in_range(1..=64).unwrap_or(16);
    let strip_prefix = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| "/api".to_owned());
    let preserve_host = u.arbitrary::<bool>().unwrap_or(false);
    let disable_observation = u.arbitrary::<bool>().unwrap_or(false);
    let without_message_signature = u.arbitrary::<bool>().unwrap_or(false);
    let client_message_signature = u.arbitrary::<bool>().unwrap_or(false);
    let response_content_digest = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0..=256).unwrap_or(64));
    let response_sig_sync = u.arbitrary::<bool>().unwrap_or(false);
    let response_sig_async = u.arbitrary::<bool>().unwrap_or(false);
    let on_request_hook = u.arbitrary::<u8>().unwrap_or(0);
    let on_response_hook = u.arbitrary::<u8>().unwrap_or(0);
    let timeout_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(1..=40).unwrap_or(10));
    let connect_timeout_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(1..=40).unwrap_or(10));
    let first_byte_timeout_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(1..=40).unwrap_or(10));
    let write_timeout_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(1..=40).unwrap_or(10));
    let read_timeout_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(1..=40).unwrap_or(10));
    let is_upgrade = u.arbitrary::<bool>().unwrap_or(false);

    FuzzDriverScenario {
        method,
        path_and_query,
        response_kind,
        response_body,
        request_body,
        oneshot_request_body,
        chunk_limit,
        strip_prefix,
        preserve_host,
        disable_observation,
        without_message_signature,
        client_message_signature,
        response_content_digest,
        response_sig_sync,
        response_sig_async,
        on_request_hook,
        on_response_hook,
        timeout_ms,
        connect_timeout_ms,
        first_byte_timeout_ms,
        write_timeout_ms,
        read_timeout_ms,
        is_upgrade,
    }
}

fn run_track_0_target_and_plan(data: &[u8]) {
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
}

fn run_track_1_mod_internals(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let method = pick_method(&mut u);
    let version = pick_version(&mut u);
    let uri = pick_uri(&mut u, URIS);
    let headers = build_headers(&mut u, 8);
    let upstream_idx = u.int_in_range(0..=(UPSTREAMS.len() - 1)).unwrap_or(0);
    let upstream_raw = UPSTREAMS[upstream_idx].to_owned();
    let strip_prefix = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| "/api".to_owned());
    let preserve_host = u.arbitrary::<bool>().unwrap_or(false);
    let downstream_target_raw = u.arbitrary::<bool>().unwrap_or(false).then(|| {
        let idx = u
            .int_in_range(0..=(DOWNSTREAM_TARGETS.len() - 1))
            .unwrap_or(0);
        DOWNSTREAM_TARGETS[idx].to_owned()
    });
    let use_h2c = u.arbitrary::<bool>().unwrap_or(false);
    let use_adaptive_h2c = u.arbitrary::<bool>().unwrap_or(false);
    let use_upgrade = u.arbitrary::<bool>().unwrap_or(false);
    let disable_observation = u.arbitrary::<bool>().unwrap_or(false);
    let without_message_signature = u.arbitrary::<bool>().unwrap_or(false);
    let has_timeouts = u.arbitrary::<bool>().unwrap_or(false);
    let response_status = pick_status(&mut u);
    let response_version = pick_version(&mut u);
    let response_headers = build_headers(&mut u, 6);
    let response_chunks = pick_chunks(&mut u, 3);
    let response_trailers = build_headers(&mut u, 3);
    let digest_max_bytes = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0..=128).unwrap_or(32));
    let response_sig_mode = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.arbitrary::<u8>().unwrap_or(0));
    let hook_mode = u.arbitrary::<u8>().unwrap_or(0);
    let use_read_timeout = u.arbitrary::<bool>().unwrap_or(false);
    let use_oneshot_body = u.arbitrary::<bool>().unwrap_or(false);
    let content_length_override = u.arbitrary::<bool>().unwrap_or(false).then(|| {
        let vals = ["0", "5", "999", "invalid"];
        let idx = u.int_in_range(0..=(vals.len() - 1)).unwrap_or(0);
        vals[idx].to_owned()
    });
    let test_trailer_body_error_mode = u.arbitrary::<u8>().unwrap_or(0);
    let test_deferred_te_mode = u.arbitrary::<u8>().unwrap_or(0);

    check_forward_mod_internals(FuzzModSpec {
        method,
        version,
        uri,
        headers,
        upstream_raw,
        strip_prefix,
        preserve_host,
        downstream_target_raw,
        use_h2c,
        use_adaptive_h2c,
        use_upgrade,
        disable_observation,
        without_message_signature,
        has_timeouts,
        response_status,
        response_version,
        response_headers,
        response_chunks,
        response_trailers,
        digest_max_bytes,
        response_sig_mode,
        hook_mode,
        use_read_timeout,
        use_oneshot_body,
        content_length_override,
        test_trailer_body_error_mode,
        test_deferred_te_mode,
    });
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let track = data[0] % 4;
    let payload = &data[1..];
    match track {
        0 => run_track_0_target_and_plan(payload),
        1 => run_track_1_mod_internals(payload),
        2 => {
            let mut u = Unstructured::new(payload);
            check_forward_driver_send(pick_driver_scenario(&mut u));
        }
        _ => {
            let mut u = Unstructured::new(payload);
            check_forward_driver_local(pick_driver_scenario(&mut u));
        }
    }
});
