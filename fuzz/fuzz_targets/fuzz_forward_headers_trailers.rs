#![no_main]

use aioduct::__fuzz::forward::{
    FuzzHeaderProtocol, check_forward_request_headers_and_trailers,
    check_forward_response_headers_and_body,
};
use arbitrary::Unstructured;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Version};
use libfuzzer_sys::fuzz_target;

const HEADER_NAMES: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
    "trailer",
    "content-length",
    "content-type",
    "authorization",
    "cookie",
    "set-cookie",
    "host",
    "x-hop-secret",
    "x-checksum",
    "x-custom",
    "x-second-hop",
];

const HEADER_VALUES: &[&str] = &[
    "keep-alive",
    "close",
    "upgrade",
    "upgrade, host",
    "te, x-hop-secret",
    "x-hop-secret, bad token",
    "trailers",
    "gzip",
    "chunked",
    "websocket",
    "h2c",
    "websocket, h2c",
    "x-checksum, authorization, content-type, x-hop-secret",
    "0",
    "5",
    "5, 5",
    "5, 6",
    "AAMAAABkAAQAAP__",
    " leading-space",
    "trailing-space ",
    "",
];

fn pick_version(u: &mut Unstructured<'_>) -> Version {
    match u.int_in_range(0..=4).unwrap_or(1) {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        3 => Version::HTTP_3,
        _ => Version::HTTP_09,
    }
}

fn pick_header_protocol(u: &mut Unstructured<'_>) -> FuzzHeaderProtocol {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzHeaderProtocol::Negotiated,
        1 => FuzzHeaderProtocol::Http10,
        2 => FuzzHeaderProtocol::Http11,
        3 => FuzzHeaderProtocol::Http2,
        _ => FuzzHeaderProtocol::Http3,
    }
}

fn pick_method(u: &mut Unstructured<'_>) -> Method {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        4 => Method::CONNECT,
        _ => Method::PUT,
    }
}

fn pick_status(u: &mut Unstructured<'_>) -> StatusCode {
    match u.int_in_range(0..=9).unwrap_or(0) {
        0 => StatusCode::CONTINUE,
        1 => StatusCode::SWITCHING_PROTOCOLS,
        2 => StatusCode::EARLY_HINTS,
        3 => StatusCode::OK,
        4 => StatusCode::CREATED,
        5 => StatusCode::NO_CONTENT,
        6 => StatusCode::RESET_CONTENT,
        7 => StatusCode::NOT_MODIFIED,
        8 => StatusCode::BAD_GATEWAY,
        _ => {
            StatusCode::from_u16(u.int_in_range(100..=599).unwrap_or(200)).unwrap_or(StatusCode::OK)
        }
    }
}

fn build_headers(u: &mut Unstructured<'_>, max: usize) -> HeaderMap {
    let mut map = HeaderMap::new();
    let count = u.int_in_range(0..=max).unwrap_or(0);
    for _ in 0..count {
        let name = if u.arbitrary::<bool>().unwrap_or(true) {
            let idx = u.int_in_range(0..=(HEADER_NAMES.len() - 1)).unwrap_or(0);
            HeaderName::from_static(HEADER_NAMES[idx])
        } else {
            let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
            let Ok(n) = HeaderName::from_bytes(&raw[..raw.len().min(32)]) else {
                continue;
            };
            n
        };
        let value = if u.arbitrary::<bool>().unwrap_or(true) {
            let idx = u.int_in_range(0..=(HEADER_VALUES.len() - 1)).unwrap_or(0);
            HeaderValue::from_static(HEADER_VALUES[idx])
        } else {
            let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
            let Ok(v) = HeaderValue::from_bytes(&raw[..raw.len().min(96)]) else {
                continue;
            };
            v
        };
        map.append(name, value);
    }
    map
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // Raw mode: interpret raw bytes as lines of `name: value` headers across key protocols.
    if let Ok(text) = std::str::from_utf8(data) {
        let mut raw_headers = HeaderMap::new();
        for line in text.lines().take(24) {
            if let Some((k, v)) = line.split_once(':')
                && let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.trim().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                )
            {
                raw_headers.append(name, val);
            }
        }
        if !raw_headers.is_empty() {
            check_forward_request_headers_and_trailers(
                Version::HTTP_11,
                FuzzHeaderProtocol::Http11,
                raw_headers.clone(),
                false,
                true,
                raw_headers.clone(),
                Version::HTTP_11,
            );
            check_forward_response_headers_and_body(
                FuzzHeaderProtocol::Http11,
                Some(Version::HTTP_11),
                Method::GET,
                StatusCode::OK,
                raw_headers.clone(),
                true,
                None,
                StatusCode::OK,
                vec![Bytes::from_static(b"body")],
                raw_headers,
            );
        }
    }

    // Structured mode: systematically explore request/response sanitization and trailer policies.
    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=1).unwrap_or(0);
    if mode == 0 {
        let inbound_version = pick_version(&mut u);
        let egress_protocol = pick_header_protocol(&mut u);
        let headers = build_headers(&mut u, 10);
        let h1_upgrade_request = u.arbitrary::<bool>().unwrap_or(false);
        let downstream_accepts_trailers = u.arbitrary::<bool>().unwrap_or(false);
        let request_trailers = build_headers(&mut u, 6);
        let selected_egress_version = pick_version(&mut u);
        check_forward_request_headers_and_trailers(
            inbound_version,
            egress_protocol,
            headers,
            h1_upgrade_request,
            downstream_accepts_trailers,
            request_trailers,
            selected_egress_version,
        );
    } else {
        let downstream_protocol = pick_header_protocol(&mut u);
        let source_version = if u.arbitrary::<bool>().unwrap_or(true) {
            Some(pick_version(&mut u))
        } else {
            None
        };
        let request_method = pick_method(&mut u);
        let status = pick_status(&mut u);
        let headers = build_headers(&mut u, 10);
        let downstream_accepts_trailers = u.arbitrary::<bool>().unwrap_or(false);
        let upgrade_offer_headers = if u.arbitrary::<bool>().unwrap_or(false) {
            Some(build_headers(&mut u, 4))
        } else {
            None
        };
        let hook_status = pick_status(&mut u);
        let chunk_count = u.int_in_range(0..=4).unwrap_or(0);
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let bytes: Vec<u8> = u.arbitrary().unwrap_or_default();
            chunks.push(Bytes::from(bytes[..bytes.len().min(32)].to_vec()));
        }
        let response_trailers = build_headers(&mut u, 6);
        check_forward_response_headers_and_body(
            downstream_protocol,
            source_version,
            request_method,
            status,
            headers,
            downstream_accepts_trailers,
            upgrade_offer_headers,
            hook_status,
            chunks,
            response_trailers,
        );
    }
});
