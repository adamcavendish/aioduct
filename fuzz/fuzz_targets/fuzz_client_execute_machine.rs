#![no_main]

use aioduct::__fuzz::client_execute_machine::{
    FuzzBodySpec, FuzzCacheSeed, FuzzExecuteConfig, FuzzHopResponse,
    check_replay_policy_and_budget_invariants, run_execute_machine_sequence,
};
use arbitrary::Unstructured;
use http::{Method, Uri};
use libfuzzer_sys::fuzz_target;

const METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::PATCH,
];

const URIS: &[&str] = &[
    "http://example.com/item",
    "https://example.com/item",
    "https://example.com:8443/api/v1?q=1",
    "http://other.example/resource",
    "https://other.example/secure",
];

const LOCATIONS: &[&str] = &[
    "/next",
    "https://example.com/same-origin",
    "https://other.example/cross-origin",
    "http://other.example/downgrade",
    "/loop#frag",
    "//other.example/scheme-rel",
    "javascript:alert(1)",
    "",
];

const DIGEST_CHALLENGES: &[&str] = &[
    "Digest realm=\"test\", nonce=\"abc123\", qop=\"auth\", algorithm=SHA-256",
    "Digest realm=\"test\", nonce=\"abc123\", stale=true, qop=\"auth\"",
    "Basic realm=\"ignored\"",
];

const CACHE_CONTROLS: &[&str] = &[
    "max-age=60",
    "no-store",
    "no-cache",
    "max-age=0, stale-if-error=60",
];

const REDIRECT_OR_STATUSES: &[u16] = &[200, 204, 301, 302, 303, 304, 307, 308, 401, 500, 502, 503];

fn pick_body(u: &mut Unstructured<'_>) -> FuzzBodySpec {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzBodySpec::Empty,
        1 => FuzzBodySpec::Buffered,
        _ => FuzzBodySpec::StreamingOneShot,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let method = METHODS[u.int_in_range(0..=(METHODS.len() - 1)).unwrap_or(0)].clone();
    let body_spec = pick_body(&mut u);

    let uri_str = URIS[u.int_in_range(0..=(URIS.len() - 1)).unwrap_or(0)];
    let initial_uri: Uri = uri_str
        .parse()
        .unwrap_or_else(|_| Uri::from_static("https://example.com/item"));

    let cache_seed = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzCacheSeed::None,
        1 => FuzzCacheSeed::Fresh,
        _ => FuzzCacheSeed::StaleWithEtagAndStaleIfError,
    };

    let cfg = FuzzExecuteConfig {
        https_only: u.arbitrary().unwrap_or(false),
        referer: u.arbitrary().unwrap_or(false),
        automatic_content_digest: u.arbitrary().unwrap_or(false),
        redirect_limit: u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| u.int_in_range(0..=4).unwrap_or(2)),
        cache_seed,
        enable_cookies: u.arbitrary().unwrap_or(false),
        enable_hsts: u.arbitrary().unwrap_or(false),
        enable_digest: u.arbitrary().unwrap_or(false),
        bypass_cache: u.arbitrary().unwrap_or(false),
        local_mode: u.arbitrary().unwrap_or(false),
        include_auth_and_secret_headers: u.arbitrary().unwrap_or(true),
        original_fragment: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| "sec1".to_owned()),
        discard_fails: u.int_in_range(0..=7).unwrap_or(1) == 0,
    };

    let hop_count = u.int_in_range(1..=8).unwrap_or(2);
    let mut hops = Vec::with_capacity(hop_count);
    for _ in 0..hop_count {
        let hop = match u.int_in_range(0..=7).unwrap_or(0) {
            0..=5 => {
                let status = REDIRECT_OR_STATUSES[u
                    .int_in_range(0..=(REDIRECT_OR_STATUSES.len() - 1))
                    .unwrap_or(0)];
                let location = if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if u.int_in_range(0..=4).unwrap_or(0) == 0 {
                        Some(
                            u.arbitrary::<String>()
                                .unwrap_or_default()
                                .chars()
                                .take(48)
                                .collect(),
                        )
                    } else {
                        Some(
                            LOCATIONS[u.int_in_range(0..=(LOCATIONS.len() - 1)).unwrap_or(0)]
                                .to_owned(),
                        )
                    }
                } else {
                    None
                };
                let www_authenticate = (status == 401).then(|| {
                    DIGEST_CHALLENGES[u
                        .int_in_range(0..=(DIGEST_CHALLENGES.len() - 1))
                        .unwrap_or(0)]
                    .to_owned()
                });
                let cache_control = u.arbitrary::<bool>().unwrap_or(false).then(|| {
                    CACHE_CONTROLS[u.int_in_range(0..=(CACHE_CONTROLS.len() - 1)).unwrap_or(0)]
                        .to_owned()
                });
                let set_cookie = u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| "sid=updated; Path=/".to_owned());
                FuzzHopResponse::Ok {
                    status,
                    location,
                    www_authenticate,
                    cache_control,
                    set_cookie,
                }
            }
            6 => FuzzHopResponse::TransportTimeout,
            _ => FuzzHopResponse::TransportIoReset,
        };
        hops.push(hop);
    }

    run_execute_machine_sequence(method.clone(), initial_uri, body_spec, &cfg, &hops);

    let max_retries = u.int_in_range(0..=4).unwrap_or(2);
    let budget_tokens = u.int_in_range(1..=6).unwrap_or(2);
    let submit_token = u.arbitrary().unwrap_or(false);
    let version_is_h2 = u.arbitrary().unwrap_or(false);
    check_replay_policy_and_budget_invariants(
        method,
        body_spec,
        max_retries,
        budget_tokens,
        submit_token,
        version_is_h2,
    );
});
