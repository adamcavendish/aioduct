#![no_main]

use aioduct::__fuzz::client_dispatch_machine::{
    FuzzDirectStepFault, FuzzDispatchBody, FuzzDispatchProtocolHint, FuzzPooledOutcome,
    check_dispatch_route_plan, check_send_classification_invariants, fuzz_service_binding_plan,
    run_direct_connect_sequence,
};
use arbitrary::Unstructured;
use http::{Method, Uri, Version};
use libfuzzer_sys::fuzz_target;

const METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
];

const URIS: &[&str] = &[
    "http://origin.example/path",
    "https://origin.example/secure",
    "http://origin.example:8080/api",
    "https://[::1]:8443/v1",
    "http://user:pass@origin.example/bad",
    "ftp://origin.example/unsupported",
];

const VERSIONS: &[Version] = &[
    Version::HTTP_10,
    Version::HTTP_11,
    Version::HTTP_2,
    Version::HTTP_3,
];

fn pick_hint(u: &mut Unstructured<'_>) -> FuzzDispatchProtocolHint {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzDispatchProtocolHint::Auto,
        1 => FuzzDispatchProtocolHint::AutoHttp1,
        2 => FuzzDispatchProtocolHint::Http1,
        3 => FuzzDispatchProtocolHint::Http2,
        4 => FuzzDispatchProtocolHint::H2c,
        5 => FuzzDispatchProtocolHint::AdaptiveH2c,
        _ => FuzzDispatchProtocolHint::Http3,
    }
}

fn pick_body(u: &mut Unstructured<'_>) -> FuzzDispatchBody {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzDispatchBody::Empty,
        1 => FuzzDispatchBody::Replayable,
        _ => FuzzDispatchBody::OneShot,
    }
}

fn pick_direct_fault(u: &mut Unstructured<'_>) -> FuzzDirectStepFault {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => FuzzDirectStepFault::Ok,
        1 => FuzzDirectStepFault::IoReset,
        2 => FuzzDirectStepFault::ConnectTimeout,
        _ => FuzzDirectStepFault::MismatchedRedialAddr,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let method = METHODS[u.int_in_range(0..=(METHODS.len() - 1)).unwrap_or(0)].clone();
    let version = VERSIONS[u.int_in_range(0..=(VERSIONS.len() - 1)).unwrap_or(1)];
    let hint = pick_hint(&mut u);
    let body = pick_body(&mut u);

    let uri: Uri = if u.int_in_range(0..=4).unwrap_or(0) == 0 {
        let raw: String = u.arbitrary().unwrap_or_default();
        raw.parse()
            .unwrap_or_else(|_| Uri::from_static("https://origin.example/fallback"))
    } else {
        URIS[u.int_in_range(0..=(URIS.len() - 1)).unwrap_or(0)]
            .parse()
            .unwrap_or_else(|_| Uri::from_static("https://origin.example/fallback"))
    };

    check_dispatch_route_plan(
        &uri,
        &method,
        version,
        hint,
        body,
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
    );

    run_direct_connect_sequence(
        u.arbitrary().unwrap_or(false),
        pick_hint(&mut u),
        u.arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u64::from(u.int_in_range(0u8..=4).unwrap_or(1))),
        pick_direct_fault(&mut u),
        pick_direct_fault(&mut u),
        pick_direct_fault(&mut u),
        pick_direct_fault(&mut u),
    );

    let outcome = match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzPooledOutcome::OkStatus(200),
        1 => FuzzPooledOutcome::OkStatus(421),
        2 => FuzzPooledOutcome::RecoveredIoReset,
        3 => FuzzPooledOutcome::FailedIoReset,
        4 => FuzzPooledOutcome::FailedTimeout,
        _ => FuzzPooledOutcome::FailedInvalidUrl,
    };
    check_send_classification_invariants(
        &method,
        body,
        u.arbitrary().unwrap_or(false),
        outcome,
        u.arbitrary().unwrap_or(true),
        u.arbitrary().unwrap_or(true),
    );

    fuzz_service_binding_plan(data);
});
