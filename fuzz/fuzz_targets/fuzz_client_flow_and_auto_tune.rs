#![no_main]

use aioduct::__fuzz::client_flow_and_auto_tune::{
    FuzzAddrKind, FuzzAddrSpec, FuzzAddressFamily, FuzzAutoTuneInput, FuzzBodyHintSpec,
    FuzzFlowConfig, FuzzFlowMethod, FuzzFlowOp, FuzzProtocolHint, FuzzRedirectBody,
    FuzzReplayInput, FuzzResolveErrorKind, FuzzResolveInput, FuzzVersionSpec,
    check_address_family_invariants, check_auto_tune_invariants, check_request_replay_invariants,
    check_resolve_invariants, run_request_flow_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const HOSTS: &[&str] = &[
    "origin.example",
    "hsts.example",
    "sub.hsts.example",
    "127.0.0.1",
    "::1",
    "[::1]",
    "::ffff:192.0.2.1",
    "[::ffff:192.0.2.1]",
    "[127.0.0.1]",
    "origin.example.",
    "other.example",
];

const URIS: &[&str] = &[
    "http://origin.example/a",
    "https://origin.example/a",
    "http://hsts.example/x",
    "http://hsts.example:80/x",
    "http://hsts.example:8080/x",
    "https://sub.hsts.example/s",
    "http://other.example/b",
    "https://other.example/b",
    "http://[::1]:8080/v6",
    "http://[0:0:0:0:0:0:0:1]:8080/v6",
    "/relative",
];

const LOCATIONS: &[&str] = &[
    "/next",
    "http://origin.example/same",
    "https://origin.example/up",
    "http://other.example/downgrade",
    "https://other.example/cross",
    "http://hsts.example:80/upgrade",
    "//other.example/scheme-rel",
    "https://user:pass@evil.example/phish",
    "ftp://other.example/bad-scheme",
    "/frag#new",
    "",
];

const CACHE_CONTROLS: &[&str] = &[
    "max-age=60",
    "no-store",
    "no-cache",
    "max-age=0, stale-if-error=30",
];

fn pick<'a, T>(u: &mut Unstructured<'_>, items: &'a [T]) -> &'a T {
    let idx = u.int_in_range(0..=(items.len() - 1)).unwrap_or(0);
    &items[idx]
}

fn pick_family(u: &mut Unstructured<'_>) -> FuzzAddressFamily {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzAddressFamily::Any,
        1 => FuzzAddressFamily::Ipv4Only,
        2 => FuzzAddressFamily::Ipv6Only,
        3 => FuzzAddressFamily::PreferIpv4,
        _ => FuzzAddressFamily::PreferIpv6,
    }
}

fn pick_addr(u: &mut Unstructured<'_>) -> FuzzAddrSpec {
    let kind = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzAddrKind::Ipv4(u.arbitrary().unwrap_or([127, 0, 0, 1])),
        1 => FuzzAddrKind::Ipv6(u.arbitrary().unwrap_or([0, 0, 0, 0, 0, 0, 0, 1])),
        _ => FuzzAddrKind::Ipv4MappedV6(u.arbitrary().unwrap_or([192, 0, 2, 1])),
    };
    FuzzAddrSpec {
        kind,
        port: u.arbitrary().unwrap_or(80),
    }
}

fn pick_version(u: &mut Unstructured<'_>) -> FuzzVersionSpec {
    match u.int_in_range(0..=4).unwrap_or(2) {
        0 => FuzzVersionSpec::Http09,
        1 => FuzzVersionSpec::Http10,
        2 => FuzzVersionSpec::Http11,
        3 => FuzzVersionSpec::Http2,
        _ => FuzzVersionSpec::Http3,
    }
}

fn pick_protocol_hint(u: &mut Unstructured<'_>) -> FuzzProtocolHint {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzProtocolHint::Auto,
        1 => FuzzProtocolHint::AutoHttp1,
        2 => FuzzProtocolHint::Http1,
        3 => FuzzProtocolHint::Http2,
        4 => FuzzProtocolHint::Http3,
        5 => FuzzProtocolHint::H2c,
        _ => FuzzProtocolHint::AdaptiveH2c,
    }
}

fn pick_method(u: &mut Unstructured<'_>) -> FuzzFlowMethod {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzFlowMethod::Get,
        1 => FuzzFlowMethod::Head,
        2 => FuzzFlowMethod::Post,
        3 => FuzzFlowMethod::Put,
        4 => FuzzFlowMethod::Delete,
        5 => FuzzFlowMethod::Patch,
        _ => FuzzFlowMethod::Options,
    }
}

fn pick_redirect_body(u: &mut Unstructured<'_>) -> FuzzRedirectBody {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzRedirectBody::Empty,
        1 => FuzzRedirectBody::Buffered,
        _ => FuzzRedirectBody::OneShot,
    }
}

fn pick_string_or_arbitrary(u: &mut Unstructured<'_>, items: &[&str]) -> String {
    if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        u.arbitrary::<String>()
            .unwrap_or_default()
            .chars()
            .take(64)
            .collect()
    } else {
        (*pick(u, items)).to_owned()
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }
    let mut u = Unstructured::new(data);

    // 1. AddressFamily invariants
    let family = pick_family(&mut u);
    let addr_count = u.int_in_range(0..=8).unwrap_or(0);
    let mut addrs = Vec::with_capacity(addr_count);
    for _ in 0..addr_count {
        addrs.push(pick_addr(&mut u));
    }
    check_address_family_invariants(family, &addrs);

    // 2. AutoTuneConfig + client::auto_tune::select_protocol invariants
    let threshold = match u.int_in_range(0..=5).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 64,
        3 => 16 * 1024 * 1024,
        4 => u64::MAX,
        _ => u.arbitrary().unwrap_or(1024),
    };
    let body_hint = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => {
            let size = match u.int_in_range(0..=5).unwrap_or(0) {
                0 => 0,
                1 => threshold.saturating_sub(1),
                2 => threshold,
                3 => threshold.saturating_add(1),
                4 => u64::MAX,
                _ => u.arbitrary().unwrap_or(0),
            };
            FuzzBodyHintSpec::Exact(size)
        }
        1 => FuzzBodyHintSpec::Bounded {
            lower: u.arbitrary().unwrap_or(0),
            upper: u.arbitrary().unwrap_or(1),
        },
        _ => FuzzBodyHintSpec::Unbounded(u.arbitrary().unwrap_or(0)),
    };
    check_auto_tune_invariants(FuzzAutoTuneInput {
        enabled: u.arbitrary().unwrap_or(true),
        threshold,
        request_version: pick_version(&mut u),
        explicit_version: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| pick_version(&mut u)),
        explicit_hint: pick_protocol_hint(&mut u),
        is_connect: u.arbitrary().unwrap_or(false),
        has_upgrade_header: u.arbitrary().unwrap_or(false),
        body_hint,
    });

    // 3. client::resolve invariants
    let resolve_error = match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzResolveErrorKind::None,
        1 => FuzzResolveErrorKind::Unsupported,
        2 => FuzzResolveErrorKind::DnsRcode(u.int_in_range(0..=15).unwrap_or(2)),
        3 => FuzzResolveErrorKind::ConnectTimeout,
        4 => FuzzResolveErrorKind::IoTimedOut,
        _ => FuzzResolveErrorKind::OtherIo,
    };
    let resolve_addr_count = u.int_in_range(0..=4).unwrap_or(2);
    let mut resolve_addrs = Vec::with_capacity(resolve_addr_count);
    for _ in 0..resolve_addr_count {
        resolve_addrs.push(pick_addr(&mut u));
    }
    check_resolve_invariants(FuzzResolveInput {
        host: pick_string_or_arbitrary(&mut u, HOSTS),
        port: u.arbitrary().unwrap_or(443),
        default_port: u.arbitrary().unwrap_or(80),
        address_family: pick_family(&mut u),
        has_resolver: u.arbitrary().unwrap_or(true),
        resolve_error,
        resolve_addrs,
        has_deadline: u.arbitrary().unwrap_or(false),
        deadline_offset_ms: u.int_in_range(0..=5_000).unwrap_or(100),
        client_side_load_balancing: u.arbitrary().unwrap_or(false),
        use_proxy: u.arbitrary().unwrap_or(false),
        force_addr: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| pick_addr(&mut u)),
        sleep_before_answer_ms: u.int_in_range(0..=20).unwrap_or(0),
    });

    // 4. client::request_flow invariants
    let flow_cfg = FuzzFlowConfig {
        https_only: u.arbitrary().unwrap_or(false),
        referer: u.arbitrary().unwrap_or(false),
        enable_hsts: u.arbitrary().unwrap_or(false),
        enable_cookies: u.arbitrary().unwrap_or(false),
        enable_netrc: u.arbitrary().unwrap_or(false),
        enable_cache: u.arbitrary().unwrap_or(false),
        enable_decompression: u.arbitrary().unwrap_or(false),
        enable_bandwidth_limit: u.arbitrary().unwrap_or(false),
        client_side_load_balancing: u.arbitrary().unwrap_or(false),
        redirect_policy_mode: u.int_in_range(0..=3).unwrap_or(1),
        multi_value_default_headers: u.arbitrary().unwrap_or(false),
    };
    let op_count = u.int_in_range(1..=10).unwrap_or(3);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        let op = match u.int_in_range(0..=6).unwrap_or(0) {
            0 => FuzzFlowOp::ApplyDefaults {
                non_empty_headers: u.arbitrary().unwrap_or(false),
                has_range: u.arbitrary().unwrap_or(false),
                skip_accept_encoding: u.arbitrary().unwrap_or(false),
            },
            1 => FuzzFlowOp::PrepareAndRefreshCookies {
                uri: (*pick(&mut u, URIS)).to_owned(),
                preexisting_cookie: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| "caller=1; dup=2".to_owned()),
                site_for_cookies: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| (*pick(&mut u, HOSTS)).to_owned()),
            },
            2 => FuzzFlowOp::AutoDigest {
                enabled: u.arbitrary().unwrap_or(false),
                has_existing_digest: u.arbitrary().unwrap_or(false),
                body_kind: u.int_in_range(0..=2).unwrap_or(0),
            },
            3 => FuzzFlowOp::PostExecute {
                method: pick_method(&mut u),
                current_uri: (*pick(&mut u, URIS)).to_owned(),
                status: *pick(
                    &mut u,
                    &[200u16, 204, 300, 301, 302, 303, 304, 305, 307, 308, 404],
                ),
                location: u
                    .arbitrary::<bool>()
                    .unwrap_or(true)
                    .then(|| pick_string_or_arbitrary(&mut u, LOCATIONS)),
                body: pick_redirect_body(&mut u),
                include_sensitive: u.arbitrary().unwrap_or(true),
                include_content_headers: u.arbitrary().unwrap_or(true),
                include_referer: u.arbitrary().unwrap_or(false),
                include_host: u.arbitrary().unwrap_or(false),
                original_fragment: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| "sec".to_owned()),
                set_hsts: u.arbitrary().unwrap_or(false),
                set_cookie: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| "jar_sid=new; Path=/".to_owned()),
                cache_control: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| (*pick(&mut u, CACHE_CONTROLS)).to_owned()),
            },
            4 => FuzzFlowOp::HstsUpgrade {
                uri: (*pick(&mut u, URIS)).to_owned(),
            },
            5 => FuzzFlowOp::RedirectedForceAddr {
                current_uri: (*pick(&mut u, URIS)).to_owned(),
                next_uri: (*pick(&mut u, URIS)).to_owned(),
                force_addr: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| pick_addr(&mut u)),
            },
            _ => {
                let len = u.int_in_range(0..=64).unwrap_or(0);
                let body_bytes = u.bytes(len).unwrap_or(&[]).to_vec();
                FuzzFlowOp::FinalizeResponse {
                    method: pick_method(&mut u),
                    uri: (*pick(&mut u, URIS)).to_owned(),
                    status: *pick(&mut u, &[200u16, 204, 206, 304, 404]),
                    body_bytes,
                    gzip_encoded: u.arbitrary().unwrap_or(false),
                    no_decompression: u.arbitrary().unwrap_or(false),
                    bypass_cache: u.arbitrary().unwrap_or(false),
                    read_timeout_ms: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=50).unwrap_or(10)),
                    max_download_bytes: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=128).unwrap_or(32)),
                    cache_control: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| (*pick(&mut u, CACHE_CONTROLS)).to_owned()),
                }
            }
        };
        ops.push(op);
    }
    run_request_flow_sequence(&flow_cfg, &ops);

    // 5. client::request_replay invariants
    let replay_len = u.int_in_range(0..=32).unwrap_or(0);
    let replay_body = u.bytes(replay_len).unwrap_or(&[]).to_vec();
    let cl_header = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some(replay_body.len().to_string()),
        2 => Some("999".to_owned()),
        _ => Some("7, 8".to_owned()),
    };
    check_request_replay_invariants(FuzzReplayInput {
        method: pick_method(&mut u),
        uri: (*pick(&mut u, URIS)).to_owned(),
        version: pick_version(&mut u),
        body: replay_body,
        exact_hint: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=64).unwrap_or(0)),
        content_length_header: cl_header,
        transfer_encoding_chunked: u.arbitrary().unwrap_or(false),
        include_owned_extensions: u.arbitrary().unwrap_or(true),
        include_unknown_extension: u.arbitrary().unwrap_or(true),
        local_mode: u.arbitrary().unwrap_or(false),
    });
});
