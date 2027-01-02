use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct_test_support::random_password;
use bytes::Bytes;
use futures_util::FutureExt;
use http::header::{
    ACCEPT_ENCODING, AGE, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING,
    CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ETAG, HeaderMap, HeaderName, HeaderValue, IF_NONE_MATCH,
    LOCATION, RANGE, RETRY_AFTER, SET_COOKIE, TRANSFER_ENCODING, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{Method, StatusCode, Uri, Version};
use http_body::Body;
use http_body_util::{BodyExt, Full};

use super::super::execute_machine::{
    ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, FinishObservation, PreparedBody,
};
use super::super::replay::{AppliedCookieHeader, FinalizedRequestState, RetryDispatch};
use super::super::{
    AttemptTimeouts, BodyReplayability, HttpEngineCore, ResponseProcessing, RetryAfterReceivedAt,
    precompute_default_headers,
};
use crate::address_family::AddressFamily;
use crate::body::{BoxBodySend, RequestBody};
use crate::cache::{CacheLookup, CacheReceipt, HttpCache};
use crate::cookie::CookieJar;
use crate::decompress::AcceptEncoding;
use crate::digest_auth::DigestAuth;
use crate::digest_fields::CONTENT_DIGEST;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeCache;
use crate::hsts::HstsStore;
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureComponent, MessageSignatureConfig,
    MessageSignatureSigner,
};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::netrc::Netrc;
use crate::observer::{ResponseDisposition, ResponseSource};
use crate::pool::{ConnectionPool, ProtocolHint, RejectedAlias};
use crate::redirect::RedirectPolicy;
use crate::response::{Response, ResponseBody};
use crate::retry::RetryBudget;
use crate::runtime::RuntimeCompletion;
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};

type EnterFakeContext = fn(Box<dyn FnOnce(&FakeHandle)>);

fn empty_core_with_clock(clock: crate::clock::LazyMonoClock) -> HttpEngineCore<()> {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    let alt_svc_cache = crate::alt_svc::AltSvcCache::new_with_clock(clock.clone());
    HttpEngineCore {
        clock: clock.clone(),
        pool: ConnectionPool::from_lazy_clock(clock.clone()),
        wall_now: std::time::SystemTime::now,
        fill_random: crate::entropy::fill_os_random,
        base_url: None,
        address_family: AddressFamily::default(),
        redirect_policy: RedirectPolicy::default(),
        timeout: None,
        connect_timeout: None,
        read_timeout: None,
        write_timeout: None,
        tcp_keepalive: None,
        tcp_keepalive_interval: None,
        tcp_keepalive_retries: None,
        local_address: None,
        #[cfg(target_os = "linux")]
        interface: None,
        #[cfg(unix)]
        unix_socket: None,
        https_only: false,
        https_service_binding: true,
        referer: false,
        no_connection_reuse: false,
        tcp_fast_open: false,
        accept_encoding: AcceptEncoding::default(),
        accept_encoding_header: None,
        default_headers: HeaderMap::new(),
        default_headers_with_accept_encoding: None,
        default_headers_has_framing: false,
        retry: None,
        cookie_jar: None,
        proxy: None,
        proxy_chain: None,
        client_side_load_balancing: false,
        resolver: None,
        auto_tune: None,
        http2: None,
        netrc: None,
        rate_limiter: None,
        bandwidth_limiter: None,
        digest_auth: None,
        message_signature: None,
        automatic_content_digest: false,
        cache: None,
        hsts: None,
        adaptive_h2c: false,
        h2c_probe_cache: H2cProbeCache::new_with_clock(clock),
        connection_coalescing: false,
        sensitive_headers: HashSet::new(),
        #[cfg(feature = "rustls")]
        tls: None,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        h3_mode: crate::http3::Http3Mode::Disabled,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        alt_svc_cache,
    }
}

fn empty_core() -> HttpEngineCore<()> {
    empty_core_with_clock(crate::clock::LazyMonoClock::fixed(
        crate::clock::MonoClock::system(),
    ))
}

fn empty_core_for<R: RuntimeCompletion>() -> HttpEngineCore<()> {
    empty_core_with_clock(crate::clock::LazyMonoClock::for_runtime::<R>())
}

fn core_timeouts<R: RuntimeCompletion>(core: &HttpEngineCore<()>) -> AttemptTimeouts {
    AttemptTimeouts::with_clock(core.clock.clock_for_runtime::<R>(), None, None)
}

fn base_input<'a>(method: Method, uri: &str) -> ExecuteInput<'a> {
    ExecuteInput {
        method,
        original_uri: uri.parse().unwrap(),
        headers: HeaderMap::new(),
        body: None,
        version: None,
        timeouts: AttemptTimeouts::default(),
        read_timeout: None,
        no_decompression: false,
        bypass_cache: false,
        force_addr: None,
        protocol_hint: ProtocolHint::Auto,
        extended_connect_protocol: None,
        automatic_content_digest: false,
        original_fragment: None,
        finalized_request: None,
        retry_peers: None,
    }
}

fn make_response(status: StatusCode, headers: &[(&str, &str)], body: &'static [u8]) -> Response {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let resp = builder
        .body(crate::body::box_send_body(
            Full::new(Bytes::from_static(body)).map_err(|never| match never {}),
        ))
        .unwrap();
    Response::from_boxed(resp, "http://origin.example/".parse().unwrap())
}

#[test]
fn execute_machine_is_send_for_send_engine_core() {
    fn assert_send<T: Send>() {}
    assert_send::<ExecuteMachine<'_, BoxBodySend>>();
}

#[test]
fn execute_machine_rejects_cleartext_when_https_only() {
    let mut core = empty_core();
    core.https_only = true;
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/secret"),
    );

    match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Finish {
            result: Err(AioductError::HttpsOnly(scheme)),
            observation: None,
        } => {
            assert_eq!(scheme, "http");
        }
        other => panic!(
            "expected HttpsOnly error, got different action: {}",
            action_name(&other)
        ),
    }
}

#[test]
fn adaptive_h2c_tracks_the_effective_scheme_after_hsts_and_redirects() {
    let mut core = empty_core();
    core.redirect_policy = RedirectPolicy::limited(2);
    let store = HstsStore::new();
    let mut headers = HeaderMap::new();
    headers.insert("strict-transport-security", "max-age=3600".parse().unwrap());
    store.store_from_response("secure.example", &headers);
    core.hsts = Some(store.into_attached());

    let mut input = base_input(Method::GET, "http://origin.example/");
    input.protocol_hint = ProtocolHint::AdaptiveH2c;
    let mut machine = ExecuteMachine::<_, SendMode>::new(&core, input);
    let ExecuteAction::Dispatch(first) = machine.step(ExecuteEvent::Start) else {
        panic!("expected initial dispatch");
    };
    assert_eq!(first.protocol_hint, ProtocolHint::AdaptiveH2c);
    for (url, expected) in [
        ("http://secure.example/", ProtocolHint::Auto),
        ("http://other.example/", ProtocolHint::AdaptiveH2c),
    ] {
        let response = make_response(StatusCode::FOUND, &[(LOCATION.as_str(), url)], b"");
        assert!(matches!(
            machine.step(ExecuteEvent::Dispatched(Ok(response))),
            ExecuteAction::DiscardBody(_)
        ));
        let ExecuteAction::Dispatch(next) = machine.step(ExecuteEvent::BodyDiscarded(Ok(0))) else {
            panic!("expected redirect dispatch");
        };
        assert_eq!(next.protocol_hint, expected);
    }
}

#[cfg(unix)]
#[test]
fn adaptive_h2c_never_forces_http2_on_unix_sockets() {
    let mut core = empty_core();
    core.unix_socket = Some("test.sock".into());
    let mut input = base_input(Method::GET, "http://origin.example/");
    input.protocol_hint = ProtocolHint::AdaptiveH2c;
    let mut machine = ExecuteMachine::<_, SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::Unsupported(_)),
            ..
        }
    ));
}

#[test]
fn execute_machine_fresh_cache_hit_short_circuits_without_dispatch() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/item".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"cached-body"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut input = base_input(Method::GET, "http://example.com/item");
    input.original_fragment = Some("frag".to_owned());
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation: None,
        } => {
            assert_eq!(pending.source, ResponseSource::CacheHit);
            assert_eq!(pending.response.fragment(), Some("frag"));
            assert!(pending.processing.is_none());
        }
        other => panic!("expected CacheHit finish, got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_redirect_drains_updates_force_addr_and_enforces_limit() {
    let mut core = empty_core();
    core.redirect_policy = RedirectPolicy::limited(2);
    core.client_side_load_balancing = true;

    let pinned: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut input = base_input(Method::GET, "http://origin.example/start");
    input.force_addr = Some(pinned);
    input.original_fragment = Some("keep".to_owned());
    input
        .headers
        .insert(AUTHORIZATION, "Bearer secret".parse().unwrap());

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    // Hop 1: initial dispatch keeps force_addr and Authorization.
    let dispatch1 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(dispatch1.force_addr, Some(pinned));
    assert!(dispatch1.request.headers().contains_key(AUTHORIZATION));

    // Same-origin redirect -> DiscardBody, preserves force_addr & fragment.
    let resp1 = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "/hop2")],
        b"redirect-1",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(resp1))) {
        ExecuteAction::DiscardBody(action) => {
            assert!(action.deadline.is_none());
            assert!(matches!(action.disposition, ResponseDisposition::Redirect));
        }
        other => panic!("expected DiscardBody, got {}", action_name(&other)),
    }

    let dispatch2 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(10))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected second Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        machine.current_uri().to_string(),
        "http://origin.example/hop2"
    );
    assert_eq!(dispatch2.force_addr, Some(pinned));
    assert!(dispatch2.request.headers().contains_key(AUTHORIZATION));

    // Cross-origin redirect -> clears force_addr and strips Authorization.
    let resp2 = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "http://other.example/hop3#override")],
        b"redirect-2",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(resp2))),
        ExecuteAction::DiscardBody(action)
            if matches!(action.disposition, ResponseDisposition::Redirect)
    ));

    let dispatch3 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(10))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected third Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        machine.current_uri().to_string(),
        "http://other.example/hop3"
    );
    assert_eq!(dispatch3.force_addr, None);
    assert!(!dispatch3.request.headers().contains_key(AUTHORIZATION));

    // Third redirect exceeds max_redirects(2) after draining body.
    let resp3 = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "http://other.example/hop4")],
        b"redirect-3",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(resp3))),
        ExecuteAction::DiscardBody(action)
            if matches!(action.disposition, ResponseDisposition::Redirect)
    ));
    match machine.step(ExecuteEvent::BodyDiscarded(Ok(10))) {
        ExecuteAction::Finish {
            result: Err(AioductError::TooManyRedirects(limit)),
            observation: None,
        } => {
            assert_eq!(limit, 2);
        }
        other => panic!("expected TooManyRedirects(2), got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_304_revalidation_reports_cache_revalidated_observation() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(CACHE_CONTROL, "max-age=0, must-revalidate".parse().unwrap());
    stored_headers.insert(ETAG, "\"v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"fresh-enough"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/resource"),
    );

    let dispatch = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        dispatch
            .request
            .headers()
            .get(IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok()),
        Some("\"v1\"")
    );

    let not_modified = make_response(StatusCode::NOT_MODIFIED, &[], b"");
    match machine.step(ExecuteEvent::Dispatched(Ok(not_modified))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation,
        } => {
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.response.status(), StatusCode::OK);
            assert!(matches!(
                observation,
                Some(FinishObservation::CacheRevalidated { superseded })
                    if superseded.status() == StatusCode::NOT_MODIFIED
            ));
        }
        other => panic!(
            "expected CacheRevalidated finish, got {}",
            action_name(&other)
        ),
    }
}

#[test]
fn execute_machine_304_revalidation_merges_headers_and_freshens_cache_entry() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/freshen-machine".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(CACHE_CONTROL, "max-age=0, must-revalidate".parse().unwrap());
    stored_headers.insert(ETAG, "\"v1\"".parse().unwrap());
    stored_headers.insert("x-version", "1".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"cached-payload"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/freshen-machine"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));

    let not_modified = make_response(
        StatusCode::NOT_MODIFIED,
        &[
            ("etag", "\"v1\""),
            ("cache-control", "max-age=3600"),
            ("x-version", "2"),
            ("x-added", "fresh"),
        ],
        b"",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(not_modified))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.response.status(), StatusCode::OK);
            assert_eq!(pending.response.headers()["x-version"], "2");
            assert_eq!(pending.response.headers()["x-added"], "fresh");
        }
        other => panic!(
            "expected CacheRevalidated finish, got {}",
            action_name(&other)
        ),
    }

    // A subsequent request must hit the freshened entry directly without dispatching.
    let mut next_machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/freshen-machine"),
    );
    match next_machine.step(ExecuteEvent::Start) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.source, ResponseSource::CacheHit);
            assert_eq!(pending.response.status(), StatusCode::OK);
            assert_eq!(pending.response.headers()["x-version"], "2");
            assert_eq!(pending.response.headers()["x-added"], "fresh");
        }
        other => panic!(
            "expected fresh CacheHit after 304, got {}",
            action_name(&other)
        ),
    }
}

//= references/rfc/rfc5861.txt#section-4
//= type=test
//# The stale-if-error Cache-Control extension indicates that when an
//# error is encountered, a cached stale response MAY be used to satisfy
//# the request, regardless of other freshness information.
#[test]
fn execute_machine_stale_if_error_serves_cached_on_5xx_after_draining() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/sie".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(
        CACHE_CONTROL,
        "max-age=0, stale-if-error=60".parse().unwrap(),
    );
    stored_headers.insert(ETAG, "\"sie-v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"stale-body"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));

    let server_err = make_response(StatusCode::SERVICE_UNAVAILABLE, &[], b"oops");
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(server_err))),
        ExecuteAction::DiscardBody(action)
            if action.deadline.is_none()
                && matches!(action.disposition, ResponseDisposition::StaleIfError)
    ));

    match machine.step(ExecuteEvent::BodyDiscarded(Ok(4))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation: None,
        } => {
            assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
            assert_eq!(pending.response.status(), StatusCode::OK);
        }
        other => panic!(
            "expected CacheStaleIfError finish, got {}",
            action_name(&other)
        ),
    }
}

//= references/rfc/rfc5861.txt#section-4
//= type=test
//# In this context, an error is any situation that would result in a
//# 500, 502, 503, or 504 HTTP response status code being returned.
#[test]
fn execute_machine_stale_if_error_matches_rfc5861_status_codes() {
    let make_cached_core = || {
        let mut core = empty_core();
        let cache = HttpCache::new();
        let uri: Uri = "http://example.com/sie-status".parse().unwrap();
        let mut stored_headers = HeaderMap::new();
        stored_headers.insert(
            CACHE_CONTROL,
            "max-age=0, stale-if-error=60".parse().unwrap(),
        );
        stored_headers.insert(ETAG, "\"sie-status-v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored_headers,
            &Bytes::from_static(b"stale-body"),
            &HeaderMap::new(),
        );
        core.cache = Some(cache.into_attached());
        core
    };

    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::GATEWAY_TIMEOUT,
    ] {
        let core = make_cached_core();
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
            &core,
            base_input(Method::GET, "http://example.com/sie-status"),
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let err_resp = make_response(status, &[], b"err");
        assert!(
            matches!(
                machine.step(ExecuteEvent::Dispatched(Ok(err_resp))),
                ExecuteAction::DiscardBody(action)
                    if matches!(action.disposition, ResponseDisposition::StaleIfError)
            ),
            "expected stale-if-error fallback for status {status}"
        );
    }

    for status in [
        StatusCode::NOT_IMPLEMENTED,
        StatusCode::HTTP_VERSION_NOT_SUPPORTED,
        StatusCode::NOT_FOUND,
    ] {
        let core = make_cached_core();
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
            &core,
            base_input(Method::GET, "http://example.com/sie-status"),
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let pass_resp = make_response(status, &[], b"pass");
        match machine.step(ExecuteEvent::Dispatched(Ok(pass_resp))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => {
                assert_eq!(
                    pending.response.status(),
                    status,
                    "status {status} must pass through without stale-if-error"
                );
                assert_ne!(pending.source, ResponseSource::CacheStaleIfError);
            }
            other => panic!(
                "expected direct finish for status {status}, got {}",
                action_name(&other)
            ),
        }
    }
}

#[test]
fn execute_machine_stale_if_error_on_error_respects_policy_and_timeout() {
    let make_cached_core = || {
        let mut core = empty_core();
        let cache = HttpCache::new();
        let uri: Uri = "http://example.com/sie-err".parse().unwrap();
        let mut stored_headers = HeaderMap::new();
        stored_headers.insert(
            CACHE_CONTROL,
            "max-age=0, stale-if-error=60".parse().unwrap(),
        );
        stored_headers.insert(ETAG, "\"sie-v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored_headers,
            &Bytes::from_static(b"stale-body"),
            &HeaderMap::new(),
        );
        core.cache = Some(cache.into_attached());
        core
    };

    // 1. Transport I/O error -> falls back to CacheStaleIfError.
    let core = make_cached_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-err"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let io_err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionReset,
        "reset",
    ));
    match machine.step(ExecuteEvent::Dispatched(Err(io_err))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation,
        } => {
            assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
            assert!(matches!(
                observation,
                Some(FinishObservation::RecoveredAfterError(err))
                    if matches!(*err, AioductError::Io(_))
            ));
        }
        other => panic!("expected CacheStaleIfError, got {}", action_name(&other)),
    }

    // 2. Policy rejection (Unsupported) -> must NOT be masked by stale-if-error.
    let core = make_cached_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-err"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    match machine.step(ExecuteEvent::Dispatched(Err(AioductError::Unsupported(
        "policy".into(),
    )))) {
        ExecuteAction::Finish {
            result: Err(AioductError::Unsupported(msg)),
            observation: Some(FinishObservation::AttemptFailed),
        } => assert_eq!(msg, "policy"),
        other => panic!("expected Unsupported error, got {}", action_name(&other)),
    }

    // 2b. Context-wrapped policy rejection (Unsupported) -> must NOT be masked by stale-if-error.
    let core = make_cached_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-err"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let wrapped_unsupported = AioductError::Unsupported("policy".into())
        .with_url("http://example.com/sie-err".parse().unwrap());
    match machine.step(ExecuteEvent::Dispatched(Err(wrapped_unsupported))) {
        ExecuteAction::Finish {
            result: Err(err),
            observation: Some(FinishObservation::AttemptFailed),
        } => {
            assert!(matches!(err.inner(), Some(AioductError::Unsupported(msg)) if msg == "policy"));
        }
        other => panic!(
            "expected context-wrapped Unsupported error, got {}",
            action_name(&other)
        ),
    }

    // 3. Overall request timeout -> must NOT be masked by stale-if-error.
    let core = make_cached_core();
    let mut input = base_input(Method::GET, "http://example.com/sie-err");
    input.timeouts = AttemptTimeouts::new(None, Some(Duration::ZERO));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    match machine.step(ExecuteEvent::Dispatched(Err(AioductError::Timeout))) {
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            observation: Some(FinishObservation::AttemptFailed),
        } => {}
        other => panic!("expected Timeout error, got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_digest_challenge_drains_commits_permit_and_preserves_force_addr() {
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));

    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let pinned: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let mut input = base_input(Method::GET, "http://example.com/protected");
    input.force_addr = Some(pinned);
    input.finalized_request = Some(&finalized);

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));

    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"test\", nonce=\"abc123\", qop=\"auth\"",
        )],
        b"auth required",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(challenge))) {
        ExecuteAction::DiscardBody(action) => {
            assert!(action.deadline.is_some());
            assert!(matches!(
                action.disposition,
                ResponseDisposition::AuthenticationReplay
            ));
        }
        other => panic!("expected DiscardBody, got {}", action_name(&other)),
    }

    // While draining, the retry attempt is not committed yet.
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);

    let retry_dispatch = match machine.step(ExecuteEvent::BodyDiscarded(Ok(13))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!(
            "expected Digest retry Dispatch, got {}",
            action_name(&other)
        ),
    };
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 1);
    assert_eq!(retry_dispatch.force_addr, Some(pinned));
    let auth = retry_dispatch
        .request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(auth.starts_with("Digest "));

    let ok = make_response(StatusCode::OK, &[], b"welcome");
    match machine.step(ExecuteEvent::Dispatched(Ok(ok))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation: None,
        } => {
            assert_eq!(pending.source, ResponseSource::Transport);
            assert_eq!(pending.response.status(), StatusCode::OK);
        }
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_dropping_during_digest_drain_refunds_retry_permit() {
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));

    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/protected");
    input.finalized_request = Some(&finalized);

    {
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let challenge = make_response(
            StatusCode::UNAUTHORIZED,
            &[(
                "www-authenticate",
                "Digest realm=\"test\", nonce=\"abc123\", qop=\"auth\"",
            )],
            b"auth required",
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
            ExecuteAction::DiscardBody(_)
        ));
        // Budget token is currently withdrawn by the permit.
        assert!(!budget.try_withdraw());
        // Drop `machine` here to simulate future cancellation mid-drain.
    }

    // Permit drop must refund the token and leave retry_attempt uncommitted.
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);
    assert!(budget.try_withdraw());
}

struct DummySigner;

impl MessageSignatureSigner for DummySigner {
    fn sign(&self, _signature_base: &[u8]) -> Result<Vec<u8>, AioductError> {
        Ok(b"sig-bytes".to_vec())
    }
}

#[test]
fn execute_machine_signing_inserts_headers_before_dispatch() {
    let mut core = empty_core();
    let config = MessageSignatureConfig::new("sig1")
        .unwrap()
        .component(MessageSignatureComponent::method());
    core.message_signature = Some(AutomaticMessageSignature::new(
        config,
        Arc::new(DummySigner),
    ));

    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        None,
    ));
    let mut input = base_input(Method::GET, "http://example.com/signed");
    input.finalized_request = Some(&finalized);

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    let signature = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::SignRequest(action) => {
            assert!(action.deadline.is_none());
            action.signature
        }
        other => panic!("expected SignRequest, got {}", action_name(&other)),
    };

    // Execute sync signer deterministically via the prepared signature's headers.
    let signed_headers = signature
        .sign_local()
        .now_or_never()
        .expect("sync signer completes immediately")
        .unwrap();
    let dispatch = match machine.step(ExecuteEvent::Signed(Ok(signed_headers))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!(
            "expected Dispatch after signing, got {}",
            action_name(&other)
        ),
    };
    assert!(dispatch.request.headers().contains_key("signature"));
    assert!(dispatch.request.headers().contains_key("signature-input"));
    assert!(finalized.lock().unwrap().has_replay_snapshot());
}

#[test]
fn execute_machine_send_mode_attaches_rejected_alias_and_refunds_unsubmitted_retry_token() {
    let core = empty_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    // First pass captures a finalized snapshot.
    {
        let mut input = base_input(Method::GET, "https://example.com/alias");
        input.finalized_request = Some(&finalized);
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
    }

    // Reserve a coalesced 421 retry and set rejected_alias.
    let attempt = finalized
        .lock()
        .unwrap()
        .try_start_configured_retry()
        .expect("retry reservation");
    finalized.lock().unwrap().record_421_recovery(
        attempt,
        Some(Arc::new(RejectedAlias::for_test("alt.example"))),
    );
    assert!(!budget.try_withdraw());

    // Second pass consumes the replay + coalesced retry token; dropping without
    // submitting RetryDispatch must refund the budget token.
    {
        let mut input = base_input(Method::GET, "https://example.com/alias");
        input.finalized_request = Some(&finalized);
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        let dispatch = match machine.step(ExecuteEvent::Start) {
            ExecuteAction::Dispatch(dispatch) => dispatch,
            other => panic!("expected Dispatch, got {}", action_name(&other)),
        };
        assert!(
            dispatch
                .request
                .extensions()
                .get::<Arc<RejectedAlias>>()
                .is_some()
        );
        assert!(
            dispatch
                .request
                .extensions()
                .get::<RetryDispatch>()
                .is_some()
        );
    }

    // Unsubmitted RetryDispatch causes Recovery421RetryToken::drop to refund budget.
    assert!(budget.try_withdraw());
}

#[test]
fn execute_machine_digest_retry_with_signing_and_permit_rollback_on_sign_drop_and_error() {
    let make_signed_digest_core = || {
        let mut core = empty_core();
        core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
        let config = MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::method());
        core.message_signature = Some(AutomaticMessageSignature::new(
            config,
            Arc::new(DummySigner),
        ));
        core
    };

    // 1. Full path: SigningInitial -> Dispatch -> 401 -> DiscardBody -> SigningDigestRetry ->
    // Dispatch -> 200.
    let core = make_signed_digest_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/signed-digest");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    let sig1 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::SignRequest(action) => action.signature,
        other => panic!("expected SignRequest, got {}", action_name(&other)),
    };
    let signed1 = sig1.sign_local().now_or_never().unwrap().unwrap();
    assert!(matches!(
        machine.step(ExecuteEvent::Signed(Ok(signed1))),
        ExecuteAction::Dispatch(_)
    ));

    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"test\", nonce=\"n1\", qop=\"auth\"",
        )],
        b"auth",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(action) if action.deadline.is_some()
    ));

    let sig2 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(4))) {
        ExecuteAction::SignRequest(action) => {
            assert!(action.deadline.is_some());
            action.signature
        }
        other => panic!("expected digest SignRequest, got {}", action_name(&other)),
    };
    // Still uncommitted while awaiting Digest retry signing.
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);

    let signed2 = sig2.sign_local().now_or_never().unwrap().unwrap();
    let retry_dispatch = match machine.step(ExecuteEvent::Signed(Ok(signed2))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Digest Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 1);
    assert!(retry_dispatch.request.headers().contains_key(AUTHORIZATION));
    assert!(retry_dispatch.request.headers().contains_key("signature"));

    let ok = make_response(StatusCode::OK, &[], b"ok");
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(ok))),
        ExecuteAction::Finish { result: Ok(_), .. }
    ));

    // 2. Dropping the machine during SigningDigestRetry refunds RetryEligibilityPermit.
    let core = make_signed_digest_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/signed-digest");
    input.finalized_request = Some(&finalized);
    {
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        let sig1 = match machine.step(ExecuteEvent::Start) {
            ExecuteAction::SignRequest(action) => action.signature,
            other => panic!("expected SignRequest, got {}", action_name(&other)),
        };
        let signed1 = sig1.sign_local().now_or_never().unwrap().unwrap();
        assert!(matches!(
            machine.step(ExecuteEvent::Signed(Ok(signed1))),
            ExecuteAction::Dispatch(_)
        ));
        let challenge = make_response(
            StatusCode::UNAUTHORIZED,
            &[(
                "www-authenticate",
                "Digest realm=\"test\", nonce=\"n2\", qop=\"auth\"",
            )],
            b"auth",
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
            ExecuteAction::DiscardBody(_)
        ));
        assert!(matches!(
            machine.step(ExecuteEvent::BodyDiscarded(Ok(4))),
            ExecuteAction::SignRequest(_)
        ));
        assert!(!budget.try_withdraw());
    }
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);
    assert!(budget.try_withdraw());

    // 3. SigningDigestRetry error also finishes with Err and refunds RetryEligibilityPermit.
    let core = make_signed_digest_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/signed-digest");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let sig1 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::SignRequest(action) => action.signature,
        other => panic!("expected SignRequest, got {}", action_name(&other)),
    };
    let signed1 = sig1.sign_local().now_or_never().unwrap().unwrap();
    assert!(matches!(
        machine.step(ExecuteEvent::Signed(Ok(signed1))),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"test\", nonce=\"n3\", qop=\"auth\"",
        )],
        b"auth",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::BodyDiscarded(Ok(4))),
        ExecuteAction::SignRequest(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::Signed(Err(AioductError::Timeout))),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);
    assert!(budget.try_withdraw());
}

#[test]
fn execute_machine_error_transitions_for_signing_digest_drain_dispatch_and_recovery_deadline() {
    // 1. SigningInitial -> Finished(Err).
    let mut core = empty_core();
    let config = MessageSignatureConfig::new("sig1")
        .unwrap()
        .component(MessageSignatureComponent::method());
    core.message_signature = Some(AutomaticMessageSignature::new(
        config,
        Arc::new(DummySigner),
    ));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sign-fail"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::SignRequest(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::Signed(Err(AioductError::Timeout))),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));

    // 2. DrainingDigestChallenge -> Finished(Err) on BodyDiscarded(Err) + permit refund.
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/drain-fail");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"test\", nonce=\"n4\", qop=\"auth\"",
        )],
        b"auth",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::BodyDiscarded(Err(AioductError::ReadTimeout))),
        ExecuteAction::Finish {
            result: Err(AioductError::ReadTimeout),
            ..
        }
    ));
    assert_eq!(finalized.lock().unwrap().retry_attempt(), 0);
    assert!(budget.try_withdraw());

    // 3. WaitingDigestDispatch -> Finished(Err).
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        None,
    ));
    let mut input = base_input(Method::GET, "http://example.com/digest-dispatch-fail");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"test\", nonce=\"n5\", qop=\"auth\"",
        )],
        b"auth",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::BodyDiscarded(Ok(4))),
        ExecuteAction::Dispatch(_)
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Err(AioductError::Timeout))),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));

    // 4. Send-mode Init fails immediately when recovery_deadline is already expired.
    let core = empty_core();
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        None,
    ));
    {
        let mut input = base_input(Method::GET, "https://example.com/expired-recovery");
        input.finalized_request = Some(&finalized);
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
    }
    let attempt = finalized
        .lock()
        .unwrap()
        .try_start_configured_retry()
        .unwrap();
    finalized.lock().unwrap().record_421_recovery(
        attempt,
        Some(Arc::new(RejectedAlias::for_test("alt.example"))),
    );
    let mut input = base_input(Method::GET, "https://example.com/expired-recovery");
    input.finalized_request = Some(&finalized);
    input.timeouts = AttemptTimeouts::new(None, Some(Duration::ZERO));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));
}

#[test]
fn execute_machine_replayed_hop_redirect_clears_replay_snapshot_and_updates_finalized_state() {
    let mut core = empty_core();
    core.redirect_policy = RedirectPolicy::limited(2);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        2,
        None,
    ));

    // First attempt records a replay snapshot for /v1.
    {
        let mut input = base_input(Method::GET, "http://example.com/v1");
        input.finalized_request = Some(&finalized);
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
    }
    assert!(
        finalized
            .lock()
            .unwrap()
            .try_start_configured_retry()
            .is_some()
    );

    // Second attempt replays /v1, gets redirected to /v2, and must dispatch /v2 fresh
    // instead of replaying the old /v1 snapshot.
    let mut input = base_input(Method::GET, "http://example.com/v1");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    assert_eq!(machine.current_uri().to_string(), "http://example.com/v1");

    let redirect = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "http://example.com/v2")],
        b"moved",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(redirect))),
        ExecuteAction::DiscardBody(_)
    ));

    let hop2 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(5))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop2 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(machine.current_uri().to_string(), "http://example.com/v2");
    assert_eq!(hop2.request.uri(), "/v2");

    // FinalizedRequestState now holds the /v2 snapshot (not /v1).
    let mut state = finalized.lock().unwrap();
    let _ = state.try_start_configured_retry();
    let next_snapshot = state.take_pending_replay().expect("snapshot for /v2");
    assert_eq!(
        next_snapshot.effective_uri().to_string(),
        "http://example.com/v2"
    );
}

#[test]
fn execute_machine_step_after_finish_returns_invalid_transition_error() {
    let core = empty_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/once"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let ok = make_response(StatusCode::OK, &[], b"done");
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(ok))),
        ExecuteAction::Finish { result: Ok(_), .. }
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::Internal { .. }),
            ..
        }
    ));
}

#[test]
fn execute_machine_terminal_error_releases_retry_token_immediately_in_step() {
    let core = empty_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));

    {
        let mut input = base_input(Method::GET, "https://example.com/expired-token");
        input.finalized_request = Some(&finalized);
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
    }

    let attempt = finalized
        .lock()
        .unwrap()
        .try_start_configured_retry()
        .unwrap();
    finalized.lock().unwrap().record_421_recovery(
        attempt,
        Some(Arc::new(RejectedAlias::for_test("alt.example"))),
    );
    assert!(!budget.try_withdraw());

    let mut input = base_input(Method::GET, "https://example.com/expired-token");
    input.finalized_request = Some(&finalized);
    input.timeouts = AttemptTimeouts::new(None, Some(Duration::ZERO));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));

    // Even before `machine` is dropped, `Finish(Err)` releases `Recovery421RetryToken`
    // and refunds `RetryBudget`.
    assert!(budget.try_withdraw());
    drop(machine);
}

#[test]
fn execute_machine_stale_if_error_honors_staleness_window_boundaries() {
    let uri: Uri = "http://example.com/sie-window".parse().unwrap();

    // Case 1: age (80s) > stale-if-error (30s), but staleness (80 - 60 = 20s) <= 30s.
    // Must serve CacheStaleIfError on both 5xx and transport I/O error.
    let make_within_window_core = || {
        let mut core = empty_core();
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            CACHE_CONTROL,
            "max-age=60, stale-if-error=30".parse().unwrap(),
        );
        resp_headers.insert(AGE, "80".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"stale-within-window"),
            &HeaderMap::new(),
        );
        core.cache = Some(cache.into_attached());
        core
    };

    // 1a. 503 response drains body and falls back to CacheStaleIfError.
    let core = make_within_window_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-window"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let err_503 = make_response(StatusCode::SERVICE_UNAVAILABLE, &[], b"unavailable");
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(err_503))),
        ExecuteAction::DiscardBody(action)
            if matches!(action.disposition, ResponseDisposition::StaleIfError)
    ));
    match machine.step(ExecuteEvent::BodyDiscarded(Ok(11))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation: None,
        } => {
            assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
        }
        other => panic!(
            "expected CacheStaleIfError on 503, got {}",
            action_name(&other)
        ),
    }

    // 1b. Transport I/O error falls back to CacheStaleIfError.
    let core = make_within_window_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-window"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let io_err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionReset,
        "reset",
    ));
    match machine.step(ExecuteEvent::Dispatched(Err(io_err))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
        }
        other => panic!(
            "expected CacheStaleIfError on I/O error, got {}",
            action_name(&other)
        ),
    }

    // Case 2: staleness (50 - 10 = 40s) > stale-if-error (30s).
    // Must NOT fall back on 503 or transport I/O error.
    let make_expired_window_core = || {
        let mut core = empty_core();
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            CACHE_CONTROL,
            "max-age=10, stale-if-error=30".parse().unwrap(),
        );
        resp_headers.insert(AGE, "50".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"stale-expired-window"),
            &HeaderMap::new(),
        );
        core.cache = Some(cache.into_attached());
        core
    };

    // 2a. 503 returns Transport response directly with no DiscardBody and no finish observation.
    let core = make_expired_window_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-window"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let err_503 = make_response(StatusCode::SERVICE_UNAVAILABLE, &[], b"unavailable");
    match machine.step(ExecuteEvent::Dispatched(Ok(err_503))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            observation: None,
        } => {
            assert_eq!(pending.source, ResponseSource::Transport);
            assert_eq!(pending.response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        other => panic!(
            "expected Transport 503 outside stale window, got {}",
            action_name(&other)
        ),
    }

    // 2b. Transport I/O error propagates as Finish(Err).
    let core = make_expired_window_core();
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/sie-window"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let io_err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionReset,
        "reset",
    ));
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Err(io_err))),
        ExecuteAction::Finish {
            result: Err(AioductError::Io(_)),
            ..
        }
    ));
}

#[test]
fn should_cache_response_enforces_request_and_response_store_rules() {
    let mut core = empty_core();
    let mut cacheable_resp = HeaderMap::new();
    cacheable_resp.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());

    // Cache disabled -> never stores.
    assert!(!core.should_cache_response(
        false,
        &Method::GET,
        &HeaderMap::new(),
        StatusCode::OK,
        &cacheable_resp,
    ));

    core.cache = Some(HttpCache::new().into_attached());

    // bypass_cache -> never stores.
    assert!(!core.should_cache_response(
        true,
        &Method::GET,
        &HeaderMap::new(),
        StatusCode::OK,
        &cacheable_resp,
    ));

    // Unsafe method (POST) -> never stores.
    assert!(!core.should_cache_response(
        false,
        &Method::POST,
        &HeaderMap::new(),
        StatusCode::OK,
        &cacheable_resp,
    ));

    // Request Range -> never stores.
    let mut range_req = HeaderMap::new();
    range_req.insert(RANGE, "bytes=0-10".parse().unwrap());
    assert!(!core.should_cache_response(
        false,
        &Method::GET,
        &range_req,
        StatusCode::OK,
        &cacheable_resp,
    ));

    // Request Cache-Control: no-store -> never stores.
    let mut no_store_req = HeaderMap::new();
    no_store_req.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    assert!(!core.should_cache_response(
        false,
        &Method::GET,
        &no_store_req,
        StatusCode::OK,
        &cacheable_resp,
    ));

    // Response no-store / private -> never stores.
    let mut no_store_resp = HeaderMap::new();
    no_store_resp.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    assert!(!core.should_cache_response(
        false,
        &Method::GET,
        &HeaderMap::new(),
        StatusCode::OK,
        &no_store_resp,
    ));
    let mut private_resp = HeaderMap::new();
    private_resp.insert(CACHE_CONTROL, "private, max-age=60".parse().unwrap());
    assert!(!core.should_cache_response(
        false,
        &Method::GET,
        &HeaderMap::new(),
        StatusCode::OK,
        &private_resp,
    ));

    // Cacheable GET and HEAD 200 + max-age=60 -> stores.
    assert!(core.should_cache_response(
        false,
        &Method::GET,
        &HeaderMap::new(),
        StatusCode::OK,
        &cacheable_resp,
    ));
    assert!(core.should_cache_response(
        false,
        &Method::HEAD,
        &HeaderMap::new(),
        StatusCode::OK,
        &cacheable_resp,
    ));
}

#[test]
fn execute_machine_stale_cache_validators_do_not_leak_across_redirect() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/old".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    resp_headers.insert(ETAG, "\"v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from_static(b"stale"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/old"),
    );

    // Hop 0 sends conditional If-None-Match generated by the cache.
    let hop0 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop0 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop0.request.headers().get(IF_NONE_MATCH).unwrap(), "\"v1\"");

    // Hop 0 receives 302 redirect -> drains redirect body -> hop 1 must NOT carry If-None-Match.
    let redirect = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "http://example.com/new")],
        b"moved",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(redirect))),
        ExecuteAction::DiscardBody(_)
    ));
    let hop1 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(5))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop1 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop1.request.uri(), "/new");
    assert!(
        !hop1.request.headers().contains_key(IF_NONE_MATCH),
        "cache-generated If-None-Match must not leak across redirects"
    );
}

#[test]
fn execute_machine_digest_retry_does_not_leak_content_digest_across_303_redirect() {
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));

    let mut input = base_input(Method::POST, "http://example.com/submit");
    input.body = Some(RequestBody::Buffered(Bytes::from_static(b"payload")));
    input.automatic_content_digest = true;

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);

    // Hop 0 POST carries automatic Content-Digest.
    let hop0 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop0 Dispatch, got {}", action_name(&other)),
    };
    assert!(hop0.request.headers().contains_key(CONTENT_DIGEST));

    // 401 Digest challenge -> drain -> authenticated retry carries both Authorization and Content-Digest.
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"abc123\", qop=\"auth\"",
        )],
        b"auth required",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(_)
    ));
    let retry_dispatch = match machine.step(ExecuteEvent::BodyDiscarded(Ok(13))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!(
            "expected Digest retry Dispatch, got {}",
            action_name(&other)
        ),
    };
    assert!(retry_dispatch.request.headers().contains_key(AUTHORIZATION));
    assert!(
        retry_dispatch
            .request
            .headers()
            .contains_key(CONTENT_DIGEST)
    );

    // Authenticated POST gets 303 See Other -> rewrites to bodyless GET without leaked Content-Digest.
    let see_other = make_response(
        StatusCode::SEE_OTHER,
        &[(LOCATION.as_str(), "http://example.com/result")],
        b"see other",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(see_other))),
        ExecuteAction::DiscardBody(_)
    ));
    let hop1 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(9))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop1 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop1.request.method(), Method::GET);
    assert_eq!(hop1.request.uri(), "/result");
    assert!(
        !hop1.request.headers().contains_key(CONTENT_DIGEST),
        "hop-0 Content-Digest must not leak onto bodyless 303 GET hop"
    );
}

#[test]
fn execute_machine_replay_preserves_all_cookie_header_values_in_cache_request_headers() {
    let mut core = empty_core();
    core.cache = Some(HttpCache::new().into_attached());
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        None,
    ));

    // Attempt 0 records a FinalizedRequestSnapshot with multiple Cookie header values.
    let mut headers = HeaderMap::new();
    headers.append(COOKIE, HeaderValue::from_static("a=1"));
    headers.append(COOKIE, HeaderValue::from_static("b=2"));
    let mut input = base_input(Method::GET, "http://example.com/multi-cookie");
    input.headers = headers;
    input.finalized_request = Some(&finalized);

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));

    // Attempt 1 replays from the recorded snapshot and returns a Transport response.
    let _ = finalized.lock().unwrap().try_start_configured_retry();
    let mut replay_input = base_input(Method::GET, "http://example.com/multi-cookie");
    replay_input.finalized_request = Some(&finalized);
    let mut replay_machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, replay_input);
    let dispatch = match replay_machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected replay Dispatch, got {}", action_name(&other)),
    };
    let wire_cookies: Vec<&str> = dispatch
        .request
        .headers()
        .get_all(COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(wire_cookies, vec!["a=1", "b=2"]);

    let ok = make_response(StatusCode::OK, &[], b"ok");
    let pending = match replay_machine.step(ExecuteEvent::Dispatched(Ok(ok))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    let processing = pending.processing.expect("transport response processing");
    let cache_cookies: Vec<&str> = processing
        .request_headers
        .get_all(COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cache_cookies, vec!["a=1", "b=2"]);
}

#[test]
fn prepared_body_implements_body_with_exact_end_stream_size_hint_and_poll_frame() {
    let poll_all = |mut body: PreparedBody| -> Vec<Bytes> {
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut chunks = Vec::new();
        loop {
            match std::pin::Pin::new(&mut body).poll_frame(&mut cx) {
                std::task::Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        chunks.push(data);
                    }
                }
                std::task::Poll::Ready(None) => break,
                std::task::Poll::Ready(Some(Err(err))) => panic!("unexpected body error: {err}"),
                std::task::Poll::Pending => panic!("unexpected Pending on synchronous body"),
            }
        }
        chunks
    };

    // 1. Empty
    let empty = PreparedBody::Empty;
    assert!(empty.is_end_stream());
    assert_eq!(empty.size_hint().exact(), Some(0));
    assert!(poll_all(empty).is_empty());

    // 2. Buffered(empty)
    let buffered_empty = PreparedBody::Buffered(Bytes::new());
    assert!(buffered_empty.is_end_stream());
    assert_eq!(buffered_empty.size_hint().exact(), Some(0));
    assert!(poll_all(buffered_empty).is_empty());

    // 3. Buffered(non-empty)
    let buffered = PreparedBody::Buffered(Bytes::from_static(b"hello"));
    assert!(!buffered.is_end_stream());
    assert_eq!(buffered.size_hint().exact(), Some(5));
    assert_eq!(poll_all(buffered), vec![Bytes::from_static(b"hello")]);

    // 4. Streaming
    let stream = crate::body::StreamingBody::new(Full::new(Bytes::from_static(b"streamed")));
    let streaming = PreparedBody::Streaming(stream);
    assert!(!streaming.is_end_stream());
    assert_eq!(streaming.size_hint().exact(), Some(8));
    assert_eq!(poll_all(streaming), vec![Bytes::from_static(b"streamed")]);
}

#[test]
fn execute_machine_streaming_body_is_one_shot_and_rejects_automatic_content_digest() {
    let core = empty_core();
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::POST,
        BodyReplayability::OneShot,
        1,
        None,
    ));

    // 1. Streaming body without automatic Content-Digest -> OneShot, no stale replay bytes, no snapshot.
    let stream = crate::body::StreamingBody::new(Full::new(Bytes::from_static(b"chunk")));
    let mut input = base_input(Method::POST, "http://example.com/upload");
    input.body = Some(RequestBody::Streaming(stream));
    input.finalized_request = Some(&finalized);

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let dispatch = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(dispatch.body_replayability, BodyReplayability::OneShot);
    assert!(dispatch.replay_bytes_for_stale.is_none());
    let mut state = finalized.lock().unwrap();
    assert!(state.try_start_configured_retry().is_none());
    assert!(state.take_pending_replay().is_none());
    drop(state);

    // 2. Streaming body with automatic Content-Digest -> Finish(Err(Unsupported)).
    let stream = crate::body::StreamingBody::new(Full::new(Bytes::from_static(b"chunk")));
    let mut input = base_input(Method::POST, "http://example.com/upload");
    input.body = Some(RequestBody::Streaming(stream));
    input.automatic_content_digest = true;

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::Unsupported(_)),
            ..
        }
    ));
}

#[test]
fn execute_machine_replay_refreshes_cookie_jar_and_digest_nonce_count() {
    let mut core = empty_core();
    core.cache = Some(HttpCache::new().into_attached());
    let jar = CookieJar::new();
    let mut set_old = HeaderMap::new();
    set_old.insert(SET_COOKIE, HeaderValue::from_static("sid=old; Path=/"));
    jar.store_from_response("example.com", "/", &set_old);
    core.cookie_jar = Some(jar.clone());
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));

    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        2,
        None,
    ));

    // Attempt 0: sends sid=old, receives 401 Digest challenge, retries with nc=00000001.
    let mut input = base_input(Method::GET, "http://example.com/account");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let hop0 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop0 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop0.request.headers().get(COOKIE).unwrap(), "sid=old");

    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"nonce-1\", qop=\"auth\"",
        )],
        b"challenge",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::DiscardBody(_)
    ));
    let auth_retry = match machine.step(ExecuteEvent::BodyDiscarded(Ok(9))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!(
            "expected Digest retry Dispatch, got {}",
            action_name(&other)
        ),
    };
    let first_auth = auth_retry
        .request
        .headers()
        .get(AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        first_auth.contains("nc=00000001"),
        "expected nc=00000001, got {first_auth}"
    );

    // Mutate cookie jar before configured replay.
    let mut set_new = HeaderMap::new();
    set_new.insert(SET_COOKIE, HeaderValue::from_static("sid=new; Path=/"));
    jar.store_from_response("example.com", "/", &set_new);

    // Attempt 1 configured replay refreshes CookieJar and Digest nc=00000002.
    assert!(
        finalized
            .lock()
            .unwrap()
            .try_start_configured_retry()
            .is_some()
    );
    let mut replay_input = base_input(Method::GET, "http://example.com/account");
    replay_input.finalized_request = Some(&finalized);
    let mut replay_machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, replay_input);
    let replay_dispatch = match replay_machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected replay Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        replay_dispatch.request.headers().get(COOKIE).unwrap(),
        "sid=new"
    );
    assert_eq!(
        replay_dispatch
            .request
            .extensions()
            .get::<AppliedCookieHeader>()
            .map(|c| c.0.to_str().unwrap()),
        Some("sid=new")
    );
    let second_auth = replay_dispatch
        .request
        .headers()
        .get(AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        second_auth.contains("nc=00000002"),
        "expected nc=00000002 on configured replay, got {second_auth}"
    );

    let ok = make_response(StatusCode::OK, &[], b"ok");
    let pending = match replay_machine.step(ExecuteEvent::Dispatched(Ok(ok))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    let processing = pending.processing.expect("transport processing");
    assert_eq!(processing.request_headers.get(COOKIE).unwrap(), "sid=new");
}

#[test]
fn execute_machine_digest_expired_deadline_and_guard_fallthroughs() {
    // 1. Expired deadline before Digest drain -> Finish(Err(Timeout)) immediately, refunding permit.
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget.clone()),
    ));
    let mut input = base_input(Method::GET, "http://example.com/expired-digest");
    input.finalized_request = Some(&finalized);
    input.timeouts = AttemptTimeouts::new(None, Some(Duration::ZERO));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"abc\", qop=\"auth\"",
        )],
        b"auth",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
        ExecuteAction::Finish {
            result: Err(AioductError::Timeout),
            ..
        }
    ));
    assert!(budget.try_withdraw());

    // 2. Non-Digest WWW-Authenticate -> returns 401 Finish(Ok) directly without DiscardBody.
    let mut core = empty_core();
    core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/basic-401"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let basic_401 = make_response(
        StatusCode::UNAUTHORIZED,
        &[("www-authenticate", "Basic realm=\"api\"")],
        b"basic",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(basic_401))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected Finish(Ok 401), got {}", action_name(&other)),
    }

    // 3. Exhausted retry permit (max_retries = 0) -> returns 401 Finish(Ok) directly.
    let finalized_zero = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        0,
        None,
    ));
    let mut input = base_input(Method::GET, "http://example.com/no-permit");
    input.finalized_request = Some(&finalized_zero);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"abc\", qop=\"auth\"",
        )],
        b"auth",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(challenge))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected Finish(Ok 401), got {}", action_name(&other)),
    }

    // 4. Streaming body (no replay snapshot) -> returns 401 Finish(Ok) directly.
    let stream = crate::body::StreamingBody::new(Full::new(Bytes::from_static(b"payload")));
    let mut input = base_input(Method::POST, "http://example.com/stream-401");
    input.body = Some(RequestBody::Streaming(stream));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"abc\", qop=\"auth\"",
        )],
        b"auth",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(challenge))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected Finish(Ok 401), got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_signing_prepare_error_send_deadline_symmetry_redirect_error_and_handoff() {
    // 1. Signing prepare error (missing required header component) -> Finish(Err).
    let mut core = empty_core();
    let config =
        MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::header(HeaderName::from_static(
                "x-required-missing",
            )));
    core.message_signature = Some(AutomaticMessageSignature::new(
        config,
        Arc::new(DummySigner),
    ));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/missing-sig-header"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Finish {
            result: Err(AioductError::MessageSignature(_)),
            ..
        }
    ));

    // 2. Send-mode normal initial signing emits deadline: None (symmetric with Local),
    //    whereas alias-recovery replay signing emits deadline: Some(_).
    let mut core = empty_core();
    let config = MessageSignatureConfig::new("sig1")
        .unwrap()
        .component(MessageSignatureComponent::method());
    core.message_signature = Some(AutomaticMessageSignature::new(
        config,
        Arc::new(DummySigner),
    ));
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        None,
    ));
    let mut input = base_input(Method::GET, "https://example.com/send-sign");
    input.finalized_request = Some(&finalized);
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let sig = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::SignRequest(action) => {
            assert!(
                action.deadline.is_none(),
                "normal Send initial signing must use deadline: None"
            );
            action.signature
        }
        other => panic!("expected SignRequest, got {}", action_name(&other)),
    };
    let signed = sig.sign_local().now_or_never().unwrap();
    assert!(matches!(
        machine.step(ExecuteEvent::Signed(signed)),
        ExecuteAction::Dispatch(_)
    ));

    // Configure alias-recovery replay -> Send signing emits deadline: Some(_).
    let attempt = finalized
        .lock()
        .unwrap()
        .try_start_configured_retry()
        .unwrap();
    finalized.lock().unwrap().record_421_recovery(
        attempt,
        Some(Arc::new(RejectedAlias::for_test("alt.example"))),
    );
    let mut recovery_input = base_input(Method::GET, "https://example.com/send-sign");
    recovery_input.finalized_request = Some(&finalized);
    let mut recovery_machine =
        ExecuteMachine::<_, crate::mode::SendMode>::new(&core, recovery_input);
    assert!(matches!(
        recovery_machine.step(ExecuteEvent::Start),
        ExecuteAction::SignRequest(action) if action.deadline.is_some()
    ));

    // 3. post_execute redirect error (https_only downgrade) -> Finish(Err(HttpsOnly)).
    let mut core = empty_core();
    core.https_only = true;
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "https://example.com/secure"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let downgrade = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "http://example.com/insecure")],
        b"downgrade",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(downgrade))),
        ExecuteAction::Finish {
            result: Err(AioductError::HttpsOnly(_)),
            ..
        }
    ));

    // 4. awaiting_handoff is true for 101 Switching Protocols and CONNECT 200 OK, false for GET 200 OK.
    let core = empty_core();
    for (method, status, expected_handoff) in [
        (Method::GET, StatusCode::SWITCHING_PROTOCOLS, true),
        (Method::CONNECT, StatusCode::OK, true),
        (Method::GET, StatusCode::OK, false),
    ] {
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
            &core,
            base_input(method, "http://example.com/handoff"),
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let resp = make_response(status, &[], b"");
        match machine.step(ExecuteEvent::Dispatched(Ok(resp))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => {
                assert_eq!(pending.awaiting_handoff, expected_handoff);
            }
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        }
    }
}

#[test]
fn request_flow_decompress_head_skip_and_store_cached_response() {
    let mut core = empty_core();

    // 1. decompress_response_if_needed skips HEAD and no_decompression=true, preserving headers.
    let head_resp = make_response(
        StatusCode::OK,
        &[
            (CONTENT_ENCODING.as_str(), "gzip"),
            (CONTENT_LENGTH.as_str(), "123"),
        ],
        b"",
    );
    let kept_head = core
        .decompress_response_if_needed(head_resp, &Method::HEAD, false, None)
        .unwrap();
    assert_eq!(kept_head.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(kept_head.headers().get(CONTENT_LENGTH).unwrap(), "123");

    let no_decomp_resp = make_response(
        StatusCode::OK,
        &[
            (CONTENT_ENCODING.as_str(), "gzip"),
            (CONTENT_LENGTH.as_str(), "5"),
        ],
        b"raw!!",
    );
    let kept_no_decomp = core
        .decompress_response_if_needed(no_decomp_resp, &Method::GET, true, None)
        .unwrap();
    assert_eq!(
        kept_no_decomp.headers().get(CONTENT_ENCODING).unwrap(),
        "gzip"
    );
    assert_eq!(kept_no_decomp.headers().get(CONTENT_LENGTH).unwrap(), "5");

    #[cfg(feature = "gzip")]
    {
        // Active GET decompression strips Content-Encoding and Content-Length,
        // proving the HEAD and no_decompression guards above short-circuited it.
        let get_resp = make_response(
            StatusCode::OK,
            &[
                (CONTENT_ENCODING.as_str(), "gzip"),
                (CONTENT_LENGTH.as_str(), "123"),
            ],
            b"",
        );
        let decompressed = core
            .decompress_response_if_needed(get_resp, &Method::GET, false, None)
            .unwrap();
        assert!(!decompressed.headers().contains_key(CONTENT_ENCODING));
        assert!(!decompressed.headers().contains_key(CONTENT_LENGTH));
    }

    // 2. store_cached_response stores in HttpCache and preserves status, headers, and fragment.
    let cache = HttpCache::new();
    core.cache = Some(cache.clone().into_attached());
    let uri: Uri = "http://example.com/cached".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
    resp_headers.insert(ETAG, HeaderValue::from_static("\"abc\""));
    let now = cache.now();
    let processing = ResponseProcessing {
        method: Method::GET,
        uri: uri.clone(),
        request_headers: HeaderMap::new(),
        cache_receipt: Some(CacheReceipt {
            request_at: now,
            received_at: now,
            received_wall: core.wall_now_unix(),
        }),
        read_timeout: None,
        no_decompression: false,
        bypass_cache: false,
    };
    let stored_resp = core.store_cached_response::<crate::mode::SendMode>(
        processing,
        StatusCode::OK,
        &resp_headers,
        Bytes::from_static(b"cached-body"),
        Some("frag".to_owned()),
    );
    assert_eq!(stored_resp.status(), StatusCode::OK);
    assert_eq!(stored_resp.headers().get(ETAG).unwrap(), "\"abc\"");
    assert_eq!(stored_resp.fragment(), Some("frag"));
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
        CacheLookup::Fresh(_)
    ));
}

#[test]
fn execute_machine_bypass_cache_strips_hop_by_hop_headers_and_preserves_explicit_version() {
    let mut core = empty_core();
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/bypass".parse().unwrap();
    let mut cached_headers = HeaderMap::new();
    cached_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=300"));
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &cached_headers,
        &Bytes::from_static(b"cached"),
        &HeaderMap::new(),
    );
    core.cache = Some(cache.into_attached());

    let mut headers = HeaderMap::new();
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("42"));
    let mut input = base_input(Method::GET, "http://example.com/bypass");
    input.headers = headers;
    input.bypass_cache = true;
    input.version = Some(Version::HTTP_2);

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let dispatch = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!(
            "expected Dispatch when bypass_cache=true, got {}",
            action_name(&other)
        ),
    };
    assert_eq!(dispatch.request.version(), Version::HTTP_2);
    assert!(!dispatch.request.headers().contains_key(TRANSFER_ENCODING));
    assert!(!dispatch.request.headers().contains_key(CONTENT_LENGTH));
}

#[test]
fn execute_machine_coalesced_retry_dispatch_is_cleared_across_redirect() {
    let core = empty_core();
    let budget = RetryBudget::new(1, 0);
    let finalized = Mutex::new(FinalizedRequestState::new(
        Method::GET,
        BodyReplayability::Empty,
        1,
        Some(budget),
    ));

    // Attempt 0 records a finalized snapshot.
    let mut input0 = base_input(Method::GET, "https://example.com/hop0");
    input0.finalized_request = Some(&finalized);
    let mut machine0 = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input0);
    assert!(matches!(
        machine0.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));

    // Configure coalesced 421 replay on attempt 1.
    let attempt = finalized
        .lock()
        .unwrap()
        .try_start_configured_retry()
        .unwrap();
    finalized.lock().unwrap().record_421_recovery(
        attempt,
        Some(Arc::new(RejectedAlias::for_test("alt.example"))),
    );

    let mut input1 = base_input(Method::GET, "https://example.com/hop0");
    input1.finalized_request = Some(&finalized);
    let mut machine1 = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input1);
    let hop0 = match machine1.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected coalesced Dispatch, got {}", action_name(&other)),
    };
    assert!(hop0.request.extensions().get::<RetryDispatch>().is_some());

    // Hop 0 receives 302 redirect -> hop 1 must NOT carry Hop 0's RetryDispatch token.
    let redirect = make_response(
        StatusCode::FOUND,
        &[(LOCATION.as_str(), "https://example.com/hop1")],
        b"moved",
    );
    assert!(matches!(
        machine1.step(ExecuteEvent::Dispatched(Ok(redirect))),
        ExecuteAction::DiscardBody(_)
    ));
    let hop1 = match machine1.step(ExecuteEvent::BodyDiscarded(Ok(5))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop1 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop1.request.uri(), "/hop1");
    assert!(
        hop1.request.extensions().get::<RetryDispatch>().is_none(),
        "hop 1 redirect must not inherit hop 0 coalesced RetryDispatch token"
    );
}

#[test]
fn execute_machine_unauthorizable_digest_challenge_returns_401_directly() {
    let mut core = empty_core();
    // Control characters in username make `HeaderValue::from_str` fail inside
    // `can_authorize_prepared` even after `prepare_challenge` parses the challenge.
    core.digest_auth = Some(DigestAuth::new("alice\r\n".into(), random_password()));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &core,
        base_input(Method::GET, "http://example.com/unauthorizable-digest"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let challenge = make_response(
        StatusCode::UNAUTHORIZED,
        &[(
            "www-authenticate",
            "Digest realm=\"api\", nonce=\"abc\", qop=\"auth\"",
        )],
        b"unauthorizable",
    );
    match machine.step(ExecuteEvent::Dispatched(Ok(challenge))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => {
            assert_eq!(pending.response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected Finish(Ok 401), got {}", action_name(&other)),
    }
}

#[test]
fn execute_machine_deferred_defaults_apply_and_materialize_on_redirect() {
    let mut default_headers = HeaderMap::new();
    default_headers.insert(USER_AGENT, HeaderValue::from_static("aioduct-test/1.0"));
    let mut secret = HeaderValue::from_static("secret-token");
    secret.set_sensitive(true);
    default_headers.insert(HeaderName::from_static("x-secret"), secret);
    default_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    default_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
    default_headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    let ae = HeaderValue::from_static("gzip");
    let (defaults, with_ae, has_framing) = precompute_default_headers(default_headers, Some(&ae));
    assert!(has_framing);

    let mut core = empty_core();
    core.accept_encoding_header = Some(ae);
    core.default_headers = defaults;
    core.default_headers_with_accept_encoding = with_ae;
    core.default_headers_has_framing = has_framing;

    // 1. Fresh POST with empty caller headers: deferred defaults populate wire
    //    headers, include Accept-Encoding, and still strip framing headers.
    let mut input = base_input(Method::POST, "http://origin.example/submit");
    input.body = Some(RequestBody::from("payload"));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let hop0 = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop0 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        hop0.request.headers().get(USER_AGENT).unwrap(),
        "aioduct-test/1.0"
    );
    assert_eq!(hop0.request.headers().get(ACCEPT_ENCODING).unwrap(), "gzip");
    assert_eq!(
        hop0.request.headers().get("x-secret").unwrap(),
        "secret-token"
    );
    assert_eq!(
        hop0.request.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert!(!hop0.request.headers().contains_key(CONTENT_LENGTH));
    assert!(!hop0.request.headers().contains_key(TRANSFER_ENCODING));

    // Cross-origin 303 redirect must materialize deferred defaults, rewrite POST->GET,
    // strip Content-Type and sensitive X-Secret, and preserve User-Agent & Accept-Encoding.
    let redirect = make_response(
        StatusCode::SEE_OTHER,
        &[(LOCATION.as_str(), "http://other.example/done")],
        b"moved",
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Dispatched(Ok(redirect))),
        ExecuteAction::DiscardBody(_)
    ));
    let hop1 = match machine.step(ExecuteEvent::BodyDiscarded(Ok(5))) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected hop1 Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(hop1.request.method(), Method::GET);
    assert_eq!(
        hop1.request.headers().get(USER_AGENT).unwrap(),
        "aioduct-test/1.0"
    );
    assert_eq!(hop1.request.headers().get(ACCEPT_ENCODING).unwrap(), "gzip");
    assert!(!hop1.request.headers().contains_key(CONTENT_TYPE));
    assert!(!hop1.request.headers().contains_key("x-secret"));

    // 2. Per-request no_decompression suppresses Accept-Encoding even with deferred defaults.
    let mut no_decomp_input = base_input(Method::GET, "http://origin.example/raw");
    no_decomp_input.no_decompression = true;
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, no_decomp_input);
    let dispatch = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(
        dispatch.request.headers().get(USER_AGENT).unwrap(),
        "aioduct-test/1.0"
    );
    assert!(!dispatch.request.headers().contains_key(ACCEPT_ENCODING));

    // 3. Default Range header suppresses automatic Accept-Encoding in pre-merged map.
    let mut range_defaults = HeaderMap::new();
    range_defaults.insert(RANGE, HeaderValue::from_static("bytes=0-10"));
    let (defaults, with_ae, has_framing) =
        precompute_default_headers(range_defaults, core.accept_encoding_header.as_ref());
    assert!(!has_framing);
    assert!(with_ae.is_none());
    assert_eq!(defaults.get(RANGE).unwrap(), "bytes=0-10");

    // 4. Explicit default Accept-Encoding is preserved over automatic Accept-Encoding.
    let mut explicit_ae = HeaderMap::new();
    explicit_ae.insert(ACCEPT_ENCODING, HeaderValue::from_static("br"));
    let (defaults, with_ae, _) =
        precompute_default_headers(explicit_ae, core.accept_encoding_header.as_ref());
    assert!(with_ae.is_none());
    assert_eq!(defaults.get(ACCEPT_ENCODING).unwrap(), "br");
}

#[test]
fn execute_machine_moves_custom_headers_when_redirects_disabled_and_skips_unused_processing() {
    let mut default_headers = HeaderMap::new();
    default_headers.insert(USER_AGENT, HeaderValue::from_static("aioduct-test/1.0"));
    let (defaults, with_ae, has_framing) = precompute_default_headers(default_headers, None);

    let mut core = empty_core();
    core.redirect_policy = RedirectPolicy::none();
    core.accept_encoding = AcceptEncoding::none();
    core.default_headers = defaults;
    core.default_headers_with_accept_encoding = with_ae;
    core.default_headers_has_framing = has_framing;

    let mut input = base_input(Method::GET, "http://origin.example/item");
    input.headers.insert(
        HeaderName::from_static("x-custom"),
        HeaderValue::from_static("yes"),
    );
    input
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from_static("12"));

    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    let dispatch = match machine.step(ExecuteEvent::Start) {
        ExecuteAction::Dispatch(dispatch) => dispatch,
        other => panic!("expected Dispatch, got {}", action_name(&other)),
    };
    assert_eq!(dispatch.request.headers().get("x-custom").unwrap(), "yes");
    assert_eq!(
        dispatch.request.headers().get(USER_AGENT).unwrap(),
        "aioduct-test/1.0"
    );
    assert!(!dispatch.request.headers().contains_key(CONTENT_LENGTH));

    let ok = make_response(StatusCode::OK, &[], b"plain");
    let pending = match machine.step(ExecuteEvent::Dispatched(Ok(ok))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    assert!(
        pending.processing.is_none(),
        "plain response without cache/read-timeout/bandwidth/encoding must skip ResponseProcessing"
    );
}

#[test]
fn execute_machine_emits_response_processing_only_when_needed() {
    // 1. Read timeout requires ResponseProcessing.
    let core = empty_core();
    let mut input = base_input(Method::GET, "http://origin.example/rt");
    input.read_timeout = Some(Duration::from_secs(5));
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&core, input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
        StatusCode::OK,
        &[],
        b"ok",
    )))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    assert!(pending.processing.is_some());

    // 2. Bandwidth limiter requires ResponseProcessing.
    let mut bw_core = empty_core();
    bw_core.bandwidth_limiter = Some(
        crate::bandwidth::BandwidthLimiter::new(1024)
            .unwrap()
            .into_attached(),
    );
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &bw_core,
        base_input(Method::GET, "http://origin.example/bw"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
        StatusCode::OK,
        &[],
        b"ok",
    )))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    assert!(pending.processing.is_some());

    // 3. Enabled cache requires ResponseProcessing unless bypass_cache is set.
    let mut cache_core = empty_core();
    cache_core.cache = Some(HttpCache::new().into_attached());
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
        &cache_core,
        base_input(Method::GET, "http://origin.example/cache"),
    );
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
        StatusCode::OK,
        &[],
        b"ok",
    )))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    assert!(pending.processing.is_some());

    let mut bypass_input = base_input(Method::GET, "http://origin.example/cache");
    bypass_input.bypass_cache = true;
    let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(&cache_core, bypass_input);
    assert!(matches!(
        machine.step(ExecuteEvent::Start),
        ExecuteAction::Dispatch(_)
    ));
    let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
        StatusCode::OK,
        &[],
        b"ok",
    )))) {
        ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } => pending,
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    };
    assert!(pending.processing.is_none());

    // 4. Content-Encoding requires ResponseProcessing only when decompression is active
    //    and the request method is not HEAD.
    #[cfg(feature = "gzip")]
    {
        let gzip_core = empty_core();
        let mut machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
            &gzip_core,
            base_input(Method::GET, "http://origin.example/gz"),
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let gz_resp = make_response(StatusCode::OK, &[(CONTENT_ENCODING.as_str(), "gzip")], b"x");
        let pending = match machine.step(ExecuteEvent::Dispatched(Ok(gz_resp))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => pending,
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        };
        assert!(pending.processing.is_some());

        let mut head_machine = ExecuteMachine::<_, crate::mode::SendMode>::new(
            &gzip_core,
            base_input(Method::HEAD, "http://origin.example/gz"),
        );
        assert!(matches!(
            head_machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let gz_head = make_response(StatusCode::OK, &[(CONTENT_ENCODING.as_str(), "gzip")], b"");
        let pending = match head_machine.step(ExecuteEvent::Dispatched(Ok(gz_head))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => pending,
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        };
        assert!(pending.processing.is_none());

        let mut no_decomp = base_input(Method::GET, "http://origin.example/gz");
        no_decomp.no_decompression = true;
        let mut no_decomp_machine =
            ExecuteMachine::<_, crate::mode::SendMode>::new(&gzip_core, no_decomp);
        assert!(matches!(
            no_decomp_machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let gz_resp = make_response(StatusCode::OK, &[(CONTENT_ENCODING.as_str(), "gzip")], b"x");
        let pending = match no_decomp_machine.step(ExecuteEvent::Dispatched(Ok(gz_resp))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => pending,
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        };
        assert!(pending.processing.is_none());
    }
}

#[test]
fn empty_bodies_produce_end_stream_zero_exact_bodies() {
    let send_empty = RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new()).into_box_body();
    assert!(send_empty.is_end_stream());
    assert_eq!(send_empty.size_hint().exact(), Some(0));

    let local_empty = RequestBody::<crate::mode::LocalMode>::Buffered(Bytes::new()).into_box_body();
    assert!(local_empty.is_end_stream());
    assert_eq!(local_empty.size_hint().exact(), Some(0));
}

fn action_name<M: crate::mode::ExecutionMode>(action: &ExecuteAction<M>) -> &'static str {
    match action {
        ExecuteAction::SignRequest(_) => "SignRequest",
        ExecuteAction::Dispatch(_) => "Dispatch",
        ExecuteAction::DiscardBody(_) => "DiscardBody",
        ExecuteAction::Finish { result: Ok(_), .. } => "Finish(Ok)",
        ExecuteAction::Finish { result: Err(_), .. } => "Finish(Err)",
    }
}

#[test]
fn execute_machine_cache_request_time_and_revalidation_follow_bound_runtime_clock() {
    use crate::runtime::fake::FakeRuntime;

    FakeRuntime::enter(|rt| {
        let cache = HttpCache::for_runtime::<FakeRuntime>();

        let mut core = empty_core_for::<FakeRuntime>();
        core.cache = Some(cache.clone().into_attached());
        let uri = "http://origin.example/virtual-cache";

        // 1. Fresh hop captures virtual request_at; storing after virtual delay
        //    accounts for response_delay in the cached entry's initial Age.
        let mut input = base_input(Method::GET, uri);
        input.timeouts = core_timeouts::<FakeRuntime>(&core);
        let mut machine = ExecuteMachine::new(&core, input);
        assert!(matches!(
            machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        rt.advance(Duration::from_secs(6));
        let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
            StatusCode::OK,
            &[("cache-control", "max-age=20"), ("etag", "\"v1\"")],
            b"first-body",
        )))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => pending,
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        };
        let headers = pending.headers().clone();
        let processing = pending.processing.expect("cache requires processing");
        let _stored = core.store_cached_response::<crate::mode::SendMode>(
            *processing,
            StatusCode::OK,
            &headers,
            Bytes::from_static(b"first-body"),
            None,
        );

        // Immediate lookup sees Age=6 from virtual response_delay.
        let parsed_uri: Uri = uri.parse().unwrap();
        let CacheLookup::Fresh(hit) = cache.lookup(&Method::GET, &parsed_uri, &HeaderMap::new())
        else {
            panic!("expected fresh cache entry");
        };
        assert_eq!(
            hit.into_http_response_with_at(cache.now(), |b| b).headers()["age"],
            "6"
        );

        // 2. Advance past max-age (6 + 14 = 20s) and verify 304 revalidation
        //    also uses ExecuteMachine's virtual request_time for response_delay.
        rt.advance(Duration::from_secs(14));
        let mut reval_input = base_input(Method::GET, uri);
        reval_input.timeouts = core_timeouts::<FakeRuntime>(&core);
        let mut machine = ExecuteMachine::new(&core, reval_input);
        let dispatched = match machine.step(ExecuteEvent::Start) {
            ExecuteAction::Dispatch(dispatched) => dispatched,
            other => panic!("expected Dispatch, got {}", action_name(&other)),
        };
        assert_eq!(dispatched.request.headers()["if-none-match"], "\"v1\"");

        rt.advance(Duration::from_secs(4));
        let pending = match machine.step(ExecuteEvent::Dispatched(Ok(make_response(
            StatusCode::NOT_MODIFIED,
            &[("cache-control", "max-age=30"), ("etag", "\"v1\"")],
            b"",
        )))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => pending,
            other => panic!("expected Finish(Ok), got {}", action_name(&other)),
        };
        assert_eq!(pending.source, ResponseSource::CacheRevalidated);
        assert_eq!(pending.headers()["age"], "4");
    });
}

#[test]
fn execute_machine_304_revalidation_uses_runtime_wall_clock_in_send_and_local_modes() {
    use crate::mode::{ExecutionMode, LocalMode, SendMode};
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    fn run<R: RuntimeCompletion, M: ExecutionMode>() {
        FakeRuntime::enter(|rt| {
            // 2025-01-01T00:00:00Z
            let base_wall = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
            rt.set_system_time(base_wall);

            let cache = HttpCache::for_runtime::<R>();
            let uri = "http://example.com/wall-reval";
            let parsed_uri: Uri = uri.parse().unwrap();

            let mut seed_headers = HeaderMap::new();
            seed_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=10"));
            seed_headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
            let t0 = cache.now();
            cache.store_at(
                &Method::GET,
                &parsed_uri,
                StatusCode::OK,
                &seed_headers,
                &Bytes::from_static(b"cached-body"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: t0,
                    received_at: t0,
                    received_wall: rt.unix_time(),
                },
            );

            // Expire entry monotonically (+10s -> wall is 00:00:10Z), then jump
            // wall clock forward independently by +3600s -> 01:00:10Z.
            rt.advance(Duration::from_secs(10));
            rt.advance_system_time(Duration::from_secs(3600));

            let mut core = empty_core_for::<R>();
            core.wall_now = R::system_time;
            core.cache = Some(cache.into_attached());

            let input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: parsed_uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut machine = ExecuteMachine::<_, M>::new(&core, input);
            let dispatched = match machine.step(ExecuteEvent::Start) {
                ExecuteAction::Dispatch(dispatched) => dispatched,
                other => panic!("expected Dispatch, got {}", action_name(&other)),
            };
            assert_eq!(dispatched.request.headers()["if-none-match"], "\"v1\"");

            let reads_before = rt.wall_reads();
            // 304 Date is 7s earlier than virtual wall clock (01:00:10Z - 01:00:03Z = 7s)
            // while monotonic response_delay is 0s -> apparent_age = 7s.
            let not_modified = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header("etag", "\"v1\"")
                .header("date", "Wed, 01 Jan 2025 01:00:03 GMT")
                .header("expires", "Wed, 01 Jan 2025 01:02:03 GMT")
                .body(M::empty_body())
                .unwrap();
            let pending = match machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                not_modified,
                parsed_uri.clone(),
            )))) {
                ExecuteAction::Finish {
                    result: Ok(pending),
                    ..
                } => pending,
                other => panic!("expected Finish(Ok), got {}", action_name(&other)),
            };
            assert_eq!(rt.wall_reads() - reads_before, 1);
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.headers()["age"], "7");
        });
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn execute_machine_digest_uses_engine_entropy_and_fails_closed_on_challenge_and_replay() {
    use crate::core::entropy::SplitMix64;
    use crate::mode::{ExecutionMode, LocalMode, SendMode};
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    type EnterFakeContext = fn(Box<dyn FnOnce(&crate::runtime::fake::FakeHandle)>);

    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion,
        M: ExecutionMode,
    {
        enter(Box::new(move |rt| {
            rt.set_entropy_seed(0xD16E_5701);
            let mut expected_rng = SplitMix64::new(0xD16E_5701);
            let expected_cnonce_1 = format!(
                "cnonce=\"{:016x}\"",
                u64::from_le_bytes(expected_rng.next_array::<8>())
            );
            let expected_cnonce_2 = format!(
                "cnonce=\"{:016x}\"",
                u64::from_le_bytes(expected_rng.next_array::<8>())
            );

            let mut core = empty_core_for::<R>();
            core.wall_now = R::system_time;
            core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));

            let uri = Uri::from_static("http://example.com/protected");
            let replay_budget = RetryBudget::new(3, 0);
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                3,
                Some(replay_budget.clone()),
            ));

            // 1. Challenge drain retry uses engine virtual entropy deterministically.
            let input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut machine = ExecuteMachine::<_, M>::new(&core, input);
            assert!(matches!(
                machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));

            let challenge_resp = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    "www-authenticate",
                    "Digest realm=\"test\", nonce=\"n1\", qop=\"auth\"",
                )
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    challenge_resp,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));

            let retry_dispatch = match machine.step(ExecuteEvent::BodyDiscarded(Ok(0))) {
                ExecuteAction::Dispatch(dispatch) => dispatch,
                other => panic!("expected Digest Dispatch, got {}", action_name(&other)),
            };
            let auth1 = retry_dispatch.request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap();
            assert!(auth1.contains(&expected_cnonce_1), "got: {auth1}");
            assert!(auth1.contains("nc=00000001"), "got: {auth1}");

            // Simulate retryable 503 after Digest authorization so `finalized`
            // holds a pending replay snapshot with `digest_challenge`.
            let retryable_503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    retryable_503,
                    uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            // 2. Configured replay refreshes Digest Authorization with the next
            // deterministic cnonce and incremented nc=00000002.
            assert!(
                finalized
                    .lock()
                    .unwrap()
                    .try_start_configured_retry()
                    .is_some()
            );
            let replay_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut replay_machine = ExecuteMachine::<_, M>::new(&core, replay_input);
            let replay_dispatch = match replay_machine.step(ExecuteEvent::Start) {
                ExecuteAction::Dispatch(dispatch) => dispatch,
                other => panic!("expected replay Dispatch, got {}", action_name(&other)),
            };
            let auth2 = replay_dispatch.request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap();
            assert!(auth2.contains(&expected_cnonce_2), "got: {auth2}");
            assert!(auth2.contains("nc=00000002"), "got: {auth2}");
            let retryable_503_again = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                replay_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    retryable_503_again,
                    uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            // 3. Failing OS entropy during configured replay fails closed BEFORE
            // dispatching anything on the wire, and in both SendMode and LocalMode
            // 421 retries refund the unsubmitted Recovery421RetryToken budget.
            rt.fail_entropy(Some(AioductError::Entropy {
                os_code: Some(38),
                message: "replay entropy failed".to_owned(),
            }));
            let attempt = finalized
                .lock()
                .unwrap()
                .try_start_configured_retry()
                .expect("third retry reservation");
            finalized.lock().unwrap().record_421_recovery(
                attempt,
                Some(Arc::new(RejectedAlias::for_test("alt.example"))),
            );
            // All 3 budget tokens are now withdrawn.
            assert!(!replay_budget.try_withdraw());

            let fail_replay_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut fail_replay_machine = ExecuteMachine::<_, M>::new(&core, fail_replay_input);
            match fail_replay_machine.step(ExecuteEvent::Start) {
                ExecuteAction::Finish {
                    result: Err(err), ..
                } => {
                    assert_eq!(
                        err,
                        AioductError::Entropy {
                            os_code: Some(38),
                            message: "replay entropy failed".to_owned(),
                        }
                    );
                }
                other => panic!(
                    "expected fail-closed Finish(Err(Entropy)), got {}",
                    action_name(&other)
                ),
            }
            // `release_terminal_state()` dropped the unsubmitted
            // `Recovery421RetryToken`, refunding its withdrawn budget token.
            assert!(replay_budget.try_withdraw());

            // 4. Failing OS entropy after draining a 401 Digest challenge fails
            // closed with AioductError::Entropy, rolls back RetryEligibilityPermit
            // (clearing pending eligibility, keeping retry_attempt == 0, and
            // refunding the RetryBudget token) so a subsequent retry succeeds.
            let challenge_budget = RetryBudget::new(1, 0);
            let challenge_finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                1,
                Some(challenge_budget.clone()),
            ));
            let fresh_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&challenge_finalized),
                retry_peers: None,
            };
            let mut challenge_fail = ExecuteMachine::<_, M>::new(&core, fresh_input);
            assert!(matches!(
                challenge_fail.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let challenge_resp_2 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    "www-authenticate",
                    "Digest realm=\"test\", nonce=\"n2\", qop=\"auth\"",
                )
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                challenge_fail.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    challenge_resp_2,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            // Permit holds the sole budget token while draining.
            assert!(!challenge_budget.try_withdraw());

            match challenge_fail.step(ExecuteEvent::BodyDiscarded(Ok(0))) {
                ExecuteAction::Finish {
                    result: Err(err), ..
                } => {
                    assert_eq!(
                        err,
                        AioductError::Entropy {
                            os_code: Some(38),
                            message: "replay entropy failed".to_owned(),
                        }
                    );
                }
                other => panic!(
                    "expected fail-closed Finish(Err(Entropy)), got {}",
                    action_name(&other)
                ),
            }
            // Permit rolled back: retry_attempt is still 0, pending eligibility
            // is cleared, and the budget token was refunded.
            assert_eq!(challenge_finalized.lock().unwrap().retry_attempt(), 0);
            assert!(challenge_budget.try_withdraw());
            challenge_budget.refund();
            assert!(
                challenge_finalized
                    .lock()
                    .unwrap()
                    .try_start_configured_retry()
                    .is_some()
            );

            // 5. `https_only` rejection runs before `refresh_digest_authorization`
            // so policy rejection does not sample CSPRNG or overwrite Entropy.
            let mut https_core = empty_core_for::<R>();
            https_core.wall_now = R::system_time;
            https_core.https_only = true;
            https_core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            let https_finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            // Capture a replay snapshot with an active digest challenge on HTTP.
            rt.fail_entropy(None);
            let seed_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&https_finalized),
                retry_peers: None,
            };
            let mut seed_machine = ExecuteMachine::<_, M>::new(&core, seed_input);
            assert!(matches!(
                seed_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let ch = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    "www-authenticate",
                    "Digest realm=\"test\", nonce=\"n3\", qop=\"auth\"",
                )
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                seed_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    ch,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert!(matches!(
                seed_machine.step(ExecuteEvent::BodyDiscarded(Ok(0))),
                ExecuteAction::Dispatch(_)
            ));
            let s503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                seed_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    s503,
                    uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert!(
                https_finalized
                    .lock()
                    .unwrap()
                    .try_start_configured_retry()
                    .is_some()
            );
            rt.fail_entropy(Some(AioductError::Entropy {
                os_code: Some(38),
                message: "must not be called before https_only".to_owned(),
            }));
            let reads_before = rt.entropy_reads();
            let https_replay_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&https_core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&https_finalized),
                retry_peers: None,
            };
            let mut https_machine = ExecuteMachine::<_, M>::new(&https_core, https_replay_input);
            match https_machine.step(ExecuteEvent::Start) {
                ExecuteAction::Finish {
                    result: Err(AioductError::HttpsOnly(scheme)),
                    ..
                } => assert_eq!(scheme, "http"),
                other => panic!(
                    "expected Finish(Err(HttpsOnly)), got {}",
                    action_name(&other)
                ),
            }
            assert_eq!(rt.entropy_reads(), reads_before);
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[test]
fn execute_machine_captures_received_at_across_transport_digest_redirect_and_cache_paths() {
    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion,
        M: ExecutionMode,
    {
        enter(Box::new(move |rt| {
            let core = empty_core_for::<R>();
            let clock = core.clock.clock_for_runtime::<R>();
            let uri = Uri::from_static("http://example.com/retry-after");
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            // 1. Without finalized_request (no retry configured): received_at stays None,
            //    no monotonic clock read is performed, and any pre-stamped extension is stripped.
            let no_retry_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut no_retry_machine = ExecuteMachine::<_, M>::new(&core, no_retry_input);
            assert!(matches!(
                no_retry_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let reads_before = rt.mono_reads();
            let mut resp_with_ra = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "5")
                .body(M::empty_body())
                .unwrap();
            resp_with_ra
                .extensions_mut()
                .insert(RetryAfterReceivedAt(clock.at(rt.now())));
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = no_retry_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_with_ra,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending))");
            };
            assert_eq!(pending.received_at, None);
            assert!(
                pending
                    .response
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none()
            );
            assert_eq!(rt.mono_reads(), reads_before);

            // 2. With finalized_request but no Retry-After: received_at stays None with zero reads.
            let without_ra_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut without_ra_machine = ExecuteMachine::<_, M>::new(&core, without_ra_input);
            assert!(matches!(
                without_ra_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let reads_before = rt.mono_reads();
            let resp_without_ra = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = without_ra_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_without_ra,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending))");
            };
            assert_eq!(pending.received_at, None);
            assert_eq!(rt.mono_reads(), reads_before);

            // 3. With finalized_request AND Retry-After: captures exact virtual receipt instant.
            let with_ra_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut with_ra_machine = ExecuteMachine::<_, M>::new(&core, with_ra_input);
            assert!(matches!(
                with_ra_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            rt.advance(Duration::from_secs(7));
            let expected_receipt = clock.at(rt.now());
            let reads_before = rt.mono_reads();
            let resp_with_ra = http::Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(RETRY_AFTER, "12")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = with_ra_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_with_ra,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending))");
            };
            assert_eq!(pending.received_at, Some(expected_receipt));
            assert_eq!(rt.mono_reads(), reads_before + 1);

            // 4. Pre-stamped RetryAfterReceivedAt (from H1 finish_response_with_receipt before pending.await)
            //    is preserved verbatim without re-reading the clock and stripped from extensions.
            let pre_stamp_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&finalized),
                retry_peers: None,
            };
            let mut pre_stamp_machine = ExecuteMachine::<_, M>::new(&core, pre_stamp_input);
            assert!(matches!(
                pre_stamp_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let earlier_stamp = clock.at(rt.now());
            rt.advance(Duration::from_secs(2));
            let reads_before = rt.mono_reads();
            let mut pre_stamped = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "5")
                .body(M::empty_body())
                .unwrap();
            pre_stamped
                .extensions_mut()
                .insert(RetryAfterReceivedAt(earlier_stamp));
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = pre_stamp_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                pre_stamped,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending))");
            };
            assert_eq!(pending.received_at, Some(earlier_stamp));
            assert!(
                pending
                    .response
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none()
            );
            assert_eq!(rt.mono_reads(), reads_before);

            // 5. WaitingDigestDispatch: 401 challenge Retry-After is discarded and the
            //    authenticated response captures the post-replay receipt instant.
            let mut digest_core = empty_core_with_clock(core.clock.clone());
            digest_core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            let digest_finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let digest_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&digest_finalized),
                retry_peers: None,
            };
            let mut digest_machine = ExecuteMachine::<_, M>::new(&digest_core, digest_input);
            assert!(matches!(
                digest_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let challenge_401 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    WWW_AUTHENTICATE,
                    r#"Digest realm="test", nonce="n1", qop="auth", algorithm=SHA-256"#,
                )
                .header(RETRY_AFTER, "99")
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                digest_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    challenge_401,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert!(matches!(
                digest_machine.step(ExecuteEvent::BodyDiscarded(Ok(0))),
                ExecuteAction::Dispatch(_)
            ));
            rt.advance(Duration::from_secs(4));
            let digest_receipt = clock.at(rt.now());
            let auth_503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "8")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = digest_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                auth_503,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending)) after Digest replay");
            };
            assert_eq!(pending.received_at, Some(digest_receipt));

            // 6. Redirect hop: hop-0 302 Retry-After is discarded and hop-1 captures its own
            //    receipt instant.
            let redirect_finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let redirect_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&redirect_finalized),
                retry_peers: None,
            };
            let mut redirect_machine = ExecuteMachine::<_, M>::new(&core, redirect_input);
            assert!(matches!(
                redirect_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let hop0_302 = http::Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "http://example.com/final-target")
                .header(RETRY_AFTER, "99")
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                redirect_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    hop0_302,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert!(matches!(
                redirect_machine.step(ExecuteEvent::BodyDiscarded(Ok(0))),
                ExecuteAction::Dispatch(_)
            ));
            rt.advance(Duration::from_secs(3));
            let hop1_receipt = clock.at(rt.now());
            let hop1_503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "6")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = redirect_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                hop1_503,
                Uri::from_static("http://example.com/final-target"),
            ))))
            else {
                panic!("expected Finish(Ok(pending)) after redirect");
            };
            assert_eq!(pending.received_at, Some(hop1_receipt));

            // 7. 304 Not Modified (`CacheRevalidated`) preserves received_at both when the
            //    304 carries Retry-After and when the stored entry carries Retry-After, and
            //    `CacheStaleIfError` captures received_at when the stale entry carries Retry-After.
            let cache = HttpCache::for_runtime::<R>();
            let mut cache_core = empty_core_with_clock(core.clock.clone());
            cache_core.wall_now = R::system_time;
            cache_core.cache = Some(cache.clone().into_attached());
            let mut stale_headers = HeaderMap::new();
            stale_headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
            stale_headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("max-age=1, stale-if-error=60"),
            );
            stale_headers.insert(RETRY_AFTER, HeaderValue::from_static("7"));
            let t0 = cache.now();
            cache.store_at(
                &Method::GET,
                &uri,
                StatusCode::NOT_IMPLEMENTED,
                &stale_headers,
                &Bytes::from_static(b"cached-501"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: t0,
                    received_at: t0,
                    received_wall: crate::core::time::UnixTime::from_system_time_saturating(
                        R::system_time(),
                    ),
                },
            );
            rt.advance(Duration::from_secs(5)); // now stale, within stale-if-error window

            // 7a. 304 without its own Retry-After carrying pre-stamped RetryAfterReceivedAt
            //     (from H1 keep-alive finish_response_with_receipt) preserves the pre-stamped
            //     instant on the revalidated response and strips the extension from `superseded`.
            let reval_finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let reval_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&reval_finalized),
                retry_peers: None,
            };
            let mut reval_machine = ExecuteMachine::<_, M>::new(&cache_core, reval_input);
            assert!(matches!(
                reval_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let reval_pre_stamp = clock.at(rt.now());
            rt.advance(Duration::from_secs(1));
            let mut resp_304 = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, "\"v1\"")
                .body(M::empty_body())
                .unwrap();
            resp_304
                .extensions_mut()
                .insert(RetryAfterReceivedAt(reval_pre_stamp));
            let ExecuteAction::Finish {
                result: Ok(pending),
                observation: Some(FinishObservation::CacheRevalidated { superseded }),
            } = reval_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_304,
                uri.clone(),
            ))))
            else {
                panic!("expected CacheRevalidated Finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.received_at, Some(reval_pre_stamp));
            assert!(
                superseded
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none(),
                "RetryAfterReceivedAt must be stripped from superseded 304 response"
            );

            // 7a-ii. 304 without its own Retry-After and without a pre-stamp samples received_at.
            rt.advance(Duration::from_secs(5)); // stale again
            let reval_unstamped_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&reval_finalized),
                retry_peers: None,
            };
            let mut reval_unstamped_machine =
                ExecuteMachine::<_, M>::new(&cache_core, reval_unstamped_input);
            assert!(matches!(
                reval_unstamped_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let reval_receipt = clock.at(rt.now());
            let resp_304_unstamped = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, "\"v1\"")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = reval_unstamped_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_304_unstamped,
                uri.clone(),
            ))))
            else {
                panic!("expected CacheRevalidated Finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.received_at, Some(reval_receipt));

            // 7b. 304 WITH pre-stamped RetryAfterReceivedAt and its own Retry-After preserves
            //     the pre-stamped instant and strips the extension from `superseded`.
            rt.advance(Duration::from_secs(5)); // stale again
            let reval_stamp_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&reval_finalized),
                retry_peers: None,
            };
            let mut reval_stamp_machine =
                ExecuteMachine::<_, M>::new(&cache_core, reval_stamp_input);
            assert!(matches!(
                reval_stamp_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let stamped_304_at = clock.at(rt.now());
            rt.advance(Duration::from_secs(1));
            let mut resp_304_with_ra = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, "\"v1\"")
                .header(RETRY_AFTER, "9")
                .body(M::empty_body())
                .unwrap();
            resp_304_with_ra
                .extensions_mut()
                .insert(RetryAfterReceivedAt(stamped_304_at));
            let ExecuteAction::Finish {
                result: Ok(pending),
                observation: Some(FinishObservation::CacheRevalidated { superseded }),
            } = reval_stamp_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_304_with_ra,
                uri.clone(),
            ))))
            else {
                panic!("expected CacheRevalidated Finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.received_at, Some(stamped_304_at));
            assert!(
                superseded
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none()
            );

            // 7c. CacheStaleIfError captures received_at when the stale entry has Retry-After.
            rt.advance(Duration::from_secs(5)); // stale again
            let sie_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&reval_finalized),
                retry_peers: None,
            };
            let mut sie_machine = ExecuteMachine::<_, M>::new(&cache_core, sie_input);
            assert!(matches!(
                sie_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let sie_receipt = clock.at(rt.now());
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = sie_machine.step(ExecuteEvent::Dispatched(Err(AioductError::Timeout)))
            else {
                panic!("expected CacheStaleIfError Finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
            assert_eq!(pending.received_at, Some(sie_receipt));

            // 7d. Revalidated 304 whose Retry-After is stripped as hop-by-hop (`Connection: Retry-After`)
            //     when the stored entry has no Retry-After yields `received_at == None`, and neither
            //     entry carrying Retry-After yields `received_at == None` with zero leaked stamps.
            let plain_uri = Uri::from_static("http://example.test/reval-no-ra");
            let mut plain_cached_headers = HeaderMap::new();
            plain_cached_headers.insert(ETAG, HeaderValue::from_static("\"p1\""));
            plain_cached_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=1"));
            let t_plain = cache.now();
            cache.store_at(
                &Method::GET,
                &plain_uri,
                StatusCode::OK,
                &plain_cached_headers,
                &Bytes::from_static(b"cached-200"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: t_plain,
                    received_at: t_plain,
                    received_wall: crate::core::time::UnixTime::from_system_time_saturating(
                        R::system_time(),
                    ),
                },
            );
            rt.advance(Duration::from_secs(5)); // stale
            for with_hop_by_hop_ra in [true, false] {
                let input = ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: plain_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::with_clock(clock, None, None),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&reval_finalized),
                    retry_peers: None,
                };
                let mut machine = ExecuteMachine::<_, M>::new(&cache_core, input);
                assert!(matches!(
                    machine.step(ExecuteEvent::Start),
                    ExecuteAction::Dispatch(_)
                ));
                let mut builder = http::Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(ETAG, "\"p1\"");
                if with_hop_by_hop_ra {
                    builder = builder
                        .header(CONNECTION, "Retry-After")
                        .header(RETRY_AFTER, "9");
                }
                let mut resp = builder.body(M::empty_body()).unwrap();
                resp.extensions_mut()
                    .insert(RetryAfterReceivedAt(clock.at(rt.now())));
                let ExecuteAction::Finish {
                    result: Ok(pending),
                    observation: Some(FinishObservation::CacheRevalidated { superseded }),
                } = machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp,
                    plain_uri.clone(),
                ))))
                else {
                    panic!("expected CacheRevalidated Finish");
                };
                assert_eq!(pending.source, ResponseSource::CacheRevalidated);
                assert_eq!(pending.received_at, None);
                assert!(
                    superseded
                        .extensions()
                        .get::<RetryAfterReceivedAt>()
                        .is_none()
                );
                rt.advance(Duration::from_secs(5));
            }

            // 7e. Non-revalidated 304 without Retry-After (no cache) carrying pre-stamped
            //     RetryAfterReceivedAt strips the extension and yields `received_at == None`.
            let raw_304_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: Some(&reval_finalized),
                retry_peers: None,
            };
            let mut raw_304_machine = ExecuteMachine::<_, M>::new(&core, raw_304_input);
            assert!(matches!(
                raw_304_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let mut raw_304 = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(M::empty_body())
                .unwrap();
            raw_304
                .extensions_mut()
                .insert(RetryAfterReceivedAt(clock.at(rt.now())));
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = raw_304_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                raw_304,
                uri.clone(),
            ))))
            else {
                panic!("expected Transport Finish for non-revalidated 304");
            };
            assert_eq!(pending.source, ResponseSource::Transport);
            assert_eq!(pending.received_at, None);
            assert!(
                pending
                    .response
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none(),
                "RetryAfterReceivedAt must never leak onto non-revalidated 304"
            );
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[test]
fn execute_machine_runtime_and_system_cache_clock_domains_are_isolated() {
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion,
        M: ExecutionMode,
    {
        let system_cache = HttpCache::new();
        let sys_uri = Uri::from_static("http://example.test/sys-cache");
        let rt_uri = Uri::from_static("http://example.test/rt-cache");

        let mut headers = HeaderMap::new();
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("max-age=10, stale-if-error=20"),
        );
        headers.insert(ETAG, HeaderValue::from_static("\"d1\""));
        system_cache.store(
            &Method::GET,
            &sys_uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"sys-body"),
            &HeaderMap::new(),
        );

        enter(Box::new(move |rt| {
            let rt_cache = HttpCache::for_runtime::<R>();
            let t0 = rt_cache.now();
            rt_cache.store_at(
                &Method::GET,
                &rt_uri,
                StatusCode::OK,
                &headers,
                &Bytes::from_static(b"rt-body"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: t0,
                    received_at: t0,
                    received_wall: rt.unix_time(),
                },
            );

            let mut sys_core = empty_core_for::<R>();
            sys_core.wall_now = R::system_time;
            sys_core.cache = Some(system_cache.clone().into_attached());

            let mut rt_core = empty_core_for::<R>();
            rt_core.wall_now = R::system_time;
            rt_core.cache = Some(rt_cache.clone().into_attached());

            let make_input = |core: &HttpEngineCore<()>, uri: &Uri| ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };

            // Advance runtime clock by 35s: SystemClock cache remains Fresh, while
            // runtime-bound cache is past both max-age(10) and stale-if-error(20).
            rt.advance(Duration::from_secs(35));

            let mut sys_machine =
                ExecuteMachine::<_, M>::new(&sys_core, make_input(&sys_core, &sys_uri));
            let ExecuteAction::Finish {
                result: Ok(sys_hit),
                ..
            } = sys_machine.step(ExecuteEvent::Start)
            else {
                panic!("SystemClock cache must remain fresh when virtual runtime advances");
            };
            assert_eq!(sys_hit.source, ResponseSource::CacheHit);

            let mut expired_machine =
                ExecuteMachine::<_, M>::new(&rt_core, make_input(&rt_core, &rt_uri));
            let ExecuteAction::Dispatch(dispatched) = expired_machine.step(ExecuteEvent::Start)
            else {
                panic!("expired runtime cache with ETag must dispatch conditional request");
            };
            assert_eq!(dispatched.request.headers()[IF_NONE_MATCH], "\"d1\"");
            let ExecuteAction::Finish {
                result: Err(err), ..
            } = expired_machine.step(ExecuteEvent::Dispatched(Err(AioductError::Timeout)))
            else {
                panic!("past stale-if-error window must surface transport error");
            };
            assert!(matches!(err, AioductError::Timeout));

            // 304 Not Modified refreshes the runtime cache cleanly.
            let mut reval_machine =
                ExecuteMachine::<_, M>::new(&rt_core, make_input(&rt_core, &rt_uri));
            assert!(matches!(
                reval_machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            rt.advance(Duration::from_secs(2));
            let resp_304 = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, "\"d1\"")
                .header(CACHE_CONTROL, "max-age=60")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = reval_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_304,
                rt_uri.clone(),
            ))))
            else {
                panic!("expected CacheRevalidated Finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            assert_eq!(pending.headers()[AGE], "2");

            rt.advance(Duration::from_secs(5));
            let mut hit_machine =
                ExecuteMachine::<_, M>::new(&rt_core, make_input(&rt_core, &rt_uri));
            let ExecuteAction::Finish {
                result: Ok(hit), ..
            } = hit_machine.step(ExecuteEvent::Start)
            else {
                panic!("revalidated entry must now serve Fresh CacheHit");
            };
            assert_eq!(hit.source, ResponseSource::CacheHit);
            assert_eq!(hit.headers()[AGE], "7");
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[test]
fn cache_request_time_refreshes_after_async_sign_digest_retry_and_stamped_wire_send() {
    struct StaticSigner;
    impl MessageSignatureSigner for StaticSigner {
        fn sign(&self, _signature_base: &[u8]) -> Result<Vec<u8>, AioductError> {
            Ok(vec![0xAA; 64])
        }
    }

    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion,
        M: ExecutionMode,
    {
        enter(Box::new(move |rt| {
            let uri = Uri::from_static("http://example.com/resource");

            // 1. Async RFC 9421 signing delay (10s) refreshes `cache.request_at`
            //    to post-signing MonoTime `t_after_sign` when `ExecuteAction::Dispatch`
            //    is emitted (even without a driver `CacheReceipt` stamp).
            let cache = HttpCache::for_runtime::<R>();
            let mut sign_core = empty_core_for::<R>();
            sign_core.wall_now = R::system_time;
            sign_core.cache = Some(cache.clone().into_attached());
            let sig_cfg = MessageSignatureConfig::new("sig1")
                .unwrap()
                .component(MessageSignatureComponent::method());
            sign_core.message_signature = Some(AutomaticMessageSignature::new(
                sig_cfg,
                Arc::new(StaticSigner),
            ));

            let input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&sign_core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut machine = ExecuteMachine::<_, M>::new(&sign_core, input);
            let ExecuteAction::SignRequest(sign_action) = machine.step(ExecuteEvent::Start) else {
                panic!("expected SignRequest action");
            };
            rt.advance(Duration::from_secs(10));
            let t_after_sign = cache.now();
            let signed = rt
                .block_on(sign_action.signature.sign_for_mode::<M>())
                .unwrap();
            assert!(matches!(
                machine.step(ExecuteEvent::Signed(Ok(signed))),
                ExecuteAction::Dispatch(_)
            ));
            assert!(machine.needs_cache_request_time());

            // Advance 1s wire RTT; without CacheReceipt stamp, request_at
            // must equal `t_after_sign` (not `t0` 10s earlier).
            rt.advance(Duration::from_secs(1));
            let resp_200 = http::Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=60")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_200,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish(Ok(pending))");
            };
            let processing = pending.processing.expect("cache enabled -> processing");
            assert_eq!(
                processing.cache_receipt.expect("cache receipt").request_at,
                t_after_sign
            );

            // 2. Digest 401 + body drain (12s) + Digest signing (3s) refreshes
            //    `cache.request_at` to post-challenge `t_after_digest_sign`,
            //    and a stamped `CacheReceipt` overrides it and is stripped
            //    from `Response::extensions()`.
            let digest_cache = HttpCache::for_runtime::<R>();
            let mut digest_core = empty_core_for::<R>();
            digest_core.wall_now = R::system_time;
            digest_core.cache = Some(digest_cache.clone().into_attached());
            digest_core.digest_auth = Some(DigestAuth::new("alice".to_owned(), random_password()));
            digest_core.message_signature = sign_core.message_signature.clone();

            let digest_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&digest_core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut dm = ExecuteMachine::<_, M>::new(&digest_core, digest_input);
            let ExecuteAction::SignRequest(s0) = dm.step(ExecuteEvent::Start) else {
                panic!("expected initial SignRequest");
            };
            let signed0 = rt.block_on(s0.signature.sign_for_mode::<M>()).unwrap();
            assert!(matches!(
                dm.step(ExecuteEvent::Signed(Ok(signed0))),
                ExecuteAction::Dispatch(_)
            ));
            let resp_401 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    WWW_AUTHENTICATE,
                    "Digest realm=\"test\", nonce=\"abc123\", qop=\"auth\", algorithm=SHA-256",
                )
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                dm.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp_401,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            rt.advance(Duration::from_secs(12));
            let ExecuteAction::SignRequest(s1) = dm.step(ExecuteEvent::BodyDiscarded(Ok(0))) else {
                panic!("expected Digest SignRequest");
            };
            rt.advance(Duration::from_secs(3));
            let t_after_digest_sign = digest_cache.now();
            let signed1 = rt.block_on(s1.signature.sign_for_mode::<M>()).unwrap();
            assert!(matches!(
                dm.step(ExecuteEvent::Signed(Ok(signed1))),
                ExecuteAction::Dispatch(_)
            ));
            assert!(dm.needs_cache_request_time());

            // Simulate additional pre-send pool/dial wait (7s), then winning
            // wire send stamped with `CacheReceipt`.
            rt.advance(Duration::from_secs(7));
            let t_wire_send = digest_cache.now();
            assert!(t_wire_send > t_after_digest_sign);
            rt.advance(Duration::from_secs(1));
            let t_wire_recv = digest_cache.now();
            let mut resp_ok = http::Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "public, max-age=60")
                .body(M::empty_body())
                .unwrap();
            resp_ok.extensions_mut().insert(CacheReceipt {
                request_at: t_wire_send,
                received_at: t_wire_recv,
                received_wall: rt.unix_time(),
            });
            let ExecuteAction::Finish {
                result: Ok(pending_ok),
                ..
            } = dm.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_ok,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish after Digest retry");
            };
            assert!(
                pending_ok
                    .response
                    .extensions()
                    .get::<CacheReceipt>()
                    .is_none(),
                "CacheReceipt must be stripped from returned response"
            );
            let receipt_ok = pending_ok
                .processing
                .expect("processing")
                .cache_receipt
                .expect("cache receipt");
            assert_eq!(receipt_ok.request_at, t_wire_send);
            assert_eq!(receipt_ok.received_at, t_wire_recv);

            // 2b. Companion Digest retry WITHOUT `CacheReceipt` stamp:
            //     verifies `finish_prepare_digest_dispatch` refreshes
            //     `cache.request_at` to `t_after_digest_sign_u` on its own.
            let digest_input_unstamped = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&digest_core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut dm_unstamped =
                ExecuteMachine::<_, M>::new(&digest_core, digest_input_unstamped);
            let ExecuteAction::SignRequest(s0_u) = dm_unstamped.step(ExecuteEvent::Start) else {
                panic!("expected initial SignRequest");
            };
            let signed0_u = rt.block_on(s0_u.signature.sign_for_mode::<M>()).unwrap();
            assert!(matches!(
                dm_unstamped.step(ExecuteEvent::Signed(Ok(signed0_u))),
                ExecuteAction::Dispatch(_)
            ));
            let resp_401_u = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    WWW_AUTHENTICATE,
                    "Digest realm=\"test\", nonce=\"abc456\", qop=\"auth\", algorithm=SHA-256",
                )
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                dm_unstamped.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp_401_u,
                    uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            rt.advance(Duration::from_secs(12));
            let ExecuteAction::SignRequest(s1_u) =
                dm_unstamped.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected Digest SignRequest");
            };
            rt.advance(Duration::from_secs(3));
            let t_after_digest_sign_u = digest_cache.now();
            let signed1_u = rt.block_on(s1_u.signature.sign_for_mode::<M>()).unwrap();
            assert!(matches!(
                dm_unstamped.step(ExecuteEvent::Signed(Ok(signed1_u))),
                ExecuteAction::Dispatch(_)
            ));
            rt.advance(Duration::from_secs(4));
            let resp_ok_u = http::Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "public, max-age=60")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending_ok_u),
                ..
            } = dm_unstamped.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_ok_u,
                uri.clone(),
            ))))
            else {
                panic!("expected Finish after unstamped Digest retry");
            };
            assert_eq!(
                pending_ok_u
                    .processing
                    .expect("processing")
                    .cache_receipt
                    .expect("cache receipt")
                    .request_at,
                t_after_digest_sign_u
            );

            // 3. 304 Not Modified revalidation uses stamped `CacheReceipt`
            //    for RFC 9111 `response_delay` and strips it from `superseded`.
            let reval_cache = HttpCache::for_runtime::<R>();
            let mut reval_core = empty_core_for::<R>();
            reval_core.wall_now = R::system_time;
            reval_core.cache = Some(reval_cache.clone().into_attached());
            let mut stored_headers = HeaderMap::new();
            stored_headers.insert(ETAG, HeaderValue::from_static("\"e1\""));
            stored_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=1"));
            let t_seed = reval_cache.now();
            reval_cache.store_at(
                &Method::GET,
                &uri,
                StatusCode::OK,
                &stored_headers,
                &Bytes::from_static(b"body"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: t_seed,
                    received_at: t_seed,
                    received_wall: crate::core::time::UnixTime::from_system_time_saturating(
                        R::system_time(),
                    ),
                },
            );
            rt.advance(Duration::from_secs(5)); // stale

            let reval_input = ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: core_timeouts::<R>(&reval_core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut rm = ExecuteMachine::<_, M>::new(&reval_core, reval_input);
            assert!(matches!(
                rm.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            // 20s pre-send wait, then wire send at `t_reval_send`, then 2s wire RTT.
            rt.advance(Duration::from_secs(20));
            let t_reval_send = reval_cache.now();
            rt.advance(Duration::from_secs(2));
            let mut resp_304 = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, "\"e1\"")
                .header(CACHE_CONTROL, "max-age=60")
                .body(M::empty_body())
                .unwrap();
            resp_304.extensions_mut().insert(CacheReceipt {
                request_at: t_reval_send,
                received_at: reval_cache.now(),
                received_wall: rt.unix_time(),
            });
            let ExecuteAction::Finish {
                result: Ok(revalidated),
                observation: Some(FinishObservation::CacheRevalidated { superseded }),
            } = rm.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_304,
                uri.clone(),
            ))))
            else {
                panic!("expected CacheRevalidated");
            };
            assert!(
                superseded.extensions().get::<CacheReceipt>().is_none(),
                "CacheReceipt must be stripped from superseded 304 response"
            );
            assert_eq!(
                revalidated.headers()[AGE],
                "2",
                "revalidated Age must reflect 2s wire RTT, not 22s including pre-send wait"
            );
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[test]
fn execute_machine_post_303_get_with_deferred_defaults_skips_post_cache_and_enables_get_cache() {
    fn run<R, M>(enter: impl FnOnce(Box<dyn FnOnce(&FakeHandle)>))
    where
        R: RuntimeCompletion,
        M: ExecutionMode,
    {
        enter(Box::new(move |rt| {
            let post_uri = Uri::from_static("http://example.test/items");
            let get_uri = Uri::from_static("http://example.test/items/42");
            let cache = HttpCache::for_runtime::<R>();

            // Pre-populate the POST target URI so we verify RFC 9111 §4.4
            // invalidation still fires even when POST skips cache storage.
            let mut seed_headers = HeaderMap::new();
            seed_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
            cache.store_at(
                &Method::GET,
                &post_uri,
                StatusCode::OK,
                &seed_headers,
                &Bytes::from_static(b"old-list"),
                &HeaderMap::new(),
                CacheReceipt {
                    request_at: cache.now(),
                    received_at: cache.now(),
                    received_wall: rt.unix_time(),
                },
            );
            assert_eq!(cache.len(), 1);

            let mut core = empty_core_for::<R>();
            core.wall_now = R::system_time;
            core.cache = Some(cache.clone().into_attached());
            core.redirect_policy = RedirectPolicy::limited(3);
            let mut default_headers = HeaderMap::new();
            default_headers.insert("x-default", HeaderValue::from_static("from-client"));
            let (defaults, with_ae, has_framing) =
                precompute_default_headers(default_headers, None);
            core.default_headers = defaults;
            core.default_headers_with_accept_encoding = with_ae;
            core.default_headers_has_framing = has_framing;

            // Hop 0: POST with empty caller headers -> `defaults_deferred == true`
            // and `needs_cache_request_time() == false`.
            let input = ExecuteInput::<M> {
                method: Method::POST,
                original_uri: post_uri.clone(),
                headers: HeaderMap::new(),
                body: Some(RequestBody::Buffered(Bytes::from_static(b"create"))),
                version: None,
                timeouts: core_timeouts::<R>(&core),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            };
            let mut machine = ExecuteMachine::<_, M>::new(&core, input);
            let ExecuteAction::Dispatch(post_dispatch) = machine.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch for POST");
            };
            assert_eq!(post_dispatch.request.method(), &Method::POST);
            assert_eq!(
                post_dispatch.request.headers().get("x-default"),
                Some(&HeaderValue::from_static("from-client"))
            );
            assert!(
                !machine.needs_cache_request_time(),
                "POST must not request CacheReceipt timestamping"
            );

            // 303 See Other to GET target -> invalidates POST URI and transitions
            // to DiscardBody -> GET hop with materialized defaults and cache enabled.
            let resp_303 = http::Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(LOCATION, "/items/42")
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::DiscardBody(_) = machine.step(ExecuteEvent::Dispatched(Ok(
                Response::from_boxed(resp_303, post_uri.clone()),
            ))) else {
                panic!("expected DiscardBody for 303 redirect");
            };
            assert!(
                cache.is_empty(),
                "POST 303 response must still invalidate cached POST target URI"
            );

            let ExecuteAction::Dispatch(get_dispatch) =
                machine.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected Dispatch for redirected GET");
            };
            assert_eq!(get_dispatch.request.method(), &Method::GET);
            assert_eq!(
                get_dispatch.request.headers().get("x-default"),
                Some(&HeaderValue::from_static("from-client")),
                "deferred default headers must be materialized on redirected GET"
            );
            assert!(
                machine.needs_cache_request_time(),
                "redirected GET must enable CacheReceipt timestamping"
            );

            let t_get_send = cache.now();
            rt.advance(Duration::from_secs(2));
            let t_get_recv = cache.now();
            let mut resp_200 = http::Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=60")
                .body(M::full_body(Bytes::from_static(b"item-42")))
                .unwrap();
            resp_200.extensions_mut().insert(CacheReceipt {
                request_at: t_get_send,
                received_at: t_get_recv,
                received_wall: rt.unix_time(),
            });
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp_200,
                get_uri.clone(),
            ))))
            else {
                panic!("expected Finish for redirected GET");
            };
            assert!(
                pending
                    .response
                    .extensions()
                    .get::<CacheReceipt>()
                    .is_none(),
                "CacheReceipt must be stripped from returned GET response"
            );
            let receipt = pending
                .processing
                .expect("cache processing enabled on redirected GET")
                .cache_receipt
                .expect("CacheReceipt must populate ResponseProcessing on redirected GET");
            assert_eq!(receipt.request_at, t_get_send);
            assert_eq!(receipt.received_at, t_get_recv);
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[test]
fn execute_machine_caches_alt_svc_and_ignores_421_and_proxied_in_send_and_local_modes() {
    use crate::client::ProxiedResponse;
    use crate::pool::PoolOrigin;

    fn run<M: ExecutionMode>() {
        let mut core = empty_core();
        core.h3_mode = crate::http3::Http3Mode::AltSvc;
        let uri: Uri = "https://origin.example/alt".parse().unwrap();
        let origin = PoolOrigin::new(http::uri::Scheme::HTTPS, uri.authority().unwrap());

        // 1. Proxied responses strip ProxiedResponse and ignore Alt-Svc.
        let mut proxied_machine = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            },
        );
        assert!(matches!(
            proxied_machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let mut proxied = http::Response::builder()
            .status(StatusCode::OK)
            .header(http::header::ALT_SVC, "h3=\":8443\"; ma=60")
            .body(M::empty_body())
            .unwrap();
        proxied.extensions_mut().insert(ProxiedResponse);
        let ExecuteAction::Finish {
            result: Ok(pending),
            ..
        } = proxied_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
            proxied,
            uri.clone(),
        ))))
        else {
            panic!("expected Ok finish");
        };
        assert!(
            pending
                .response
                .extensions()
                .get::<ProxiedResponse>()
                .is_none()
        );
        assert_eq!(core.alt_svc_cache.lookup_h3(&origin), None);

        // 2. 421 Misdirected Request ignores Alt-Svc (RFC 7838 §6).
        let mut misdirected_machine = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            },
        );
        assert!(matches!(
            misdirected_machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let misdirected = http::Response::builder()
            .status(StatusCode::MISDIRECTED_REQUEST)
            .header(http::header::ALT_SVC, "h3=\":8443\"; ma=60")
            .body(M::empty_body())
            .unwrap();
        assert!(matches!(
            misdirected_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                misdirected,
                uri.clone(),
            )))),
            ExecuteAction::Finish { result: Ok(_), .. }
        ));
        assert_eq!(core.alt_svc_cache.lookup_h3(&origin), None);

        // 3. Direct non-421 HTTPS response caches Alt-Svc in both SendMode and LocalMode.
        let mut direct_machine = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::Auto,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: None,
                retry_peers: None,
            },
        );
        assert!(matches!(
            direct_machine.step(ExecuteEvent::Start),
            ExecuteAction::Dispatch(_)
        ));
        let direct = http::Response::builder()
            .status(StatusCode::OK)
            .header(http::header::ALT_SVC, "h3=\":8443\"; ma=60")
            .body(M::empty_body())
            .unwrap();
        assert!(matches!(
            direct_machine.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                direct,
                uri.clone(),
            )))),
            ExecuteAction::Finish { result: Ok(_), .. }
        ));
        let (host, port) = core
            .alt_svc_cache
            .lookup_h3(&origin)
            .expect("Alt-Svc must be cached in both SendMode and LocalMode");
        assert!(host.is_none());
        assert_eq!(port, 8443);
    }

    run::<SendMode>();
    run::<LocalMode>();
}

struct RecordingSigner {
    bases: Arc<Mutex<Vec<String>>>,
}

impl MessageSignatureSigner for RecordingSigner {
    fn sign(&self, signature_base: &[u8]) -> Result<Vec<u8>, AioductError> {
        self.bases
            .lock()
            .unwrap()
            .push(String::from_utf8(signature_base.to_vec()).unwrap());
        Ok(b"recorded-sig".to_vec())
    }
}

#[test]
fn hsts_learned_during_retry_backoff_upgrades_snapshot_port_host_cookies_netrc_h2c_and_signature() {
    fn run<M: ExecutionMode>() {
        let mut core = empty_core();
        let hsts = HstsStore::new();
        core.hsts = Some(hsts.clone().into_attached());

        let jar = CookieJar::new();
        let mut initial_cookies = HeaderMap::new();
        initial_cookies.insert(SET_COOKIE, HeaderValue::from_static("plain=1; Path=/"));
        initial_cookies.append(
            SET_COOKIE,
            HeaderValue::from_static("secret=2; Secure; Path=/"),
        );
        jar.store_from_response("example.com", "/", &initial_cookies);
        core.cookie_jar = Some(jar);

        let netrc_pass = random_password();
        core.netrc = Some(crate::netrc::Netrc::parse(&format!(
            "machine example.com login alice password {netrc_pass}\n"
        )));

        let signed_bases = Arc::new(Mutex::new(Vec::new()));
        let sig_config = MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::scheme())
            .component(MessageSignatureComponent::authority())
            .component(MessageSignatureComponent::target_uri())
            .component(MessageSignatureComponent::header(http::header::HOST))
            .component(MessageSignatureComponent::header(COOKIE));
        core.message_signature = Some(AutomaticMessageSignature::new(
            sig_config,
            Arc::new(RecordingSigner {
                bases: Arc::clone(&signed_bases),
            }),
        ));

        let finalized = Mutex::new(FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            3,
            None,
        ));

        // Attempt 0: host is not yet a Known HSTS Host -> cleartext http://example.com:80/api?k=1.
        let mut machine0 = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: "http://example.com:80/api?k=1".parse().unwrap(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::AdaptiveH2c,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: Some("frag".to_owned()),
                finalized_request: Some(&finalized),
                retry_peers: None,
            },
        );
        let sig0 = match machine0.step(ExecuteEvent::Start) {
            ExecuteAction::SignRequest(action) => action.signature,
            other => panic!("expected SignRequest, got {}", action_name(&other)),
        };
        let signed0 = sig0.sign_local().now_or_never().unwrap().unwrap();
        let dispatch0 = match machine0.step(ExecuteEvent::Signed(Ok(signed0))) {
            ExecuteAction::Dispatch(dispatch) => dispatch,
            other => panic!("expected Dispatch, got {}", action_name(&other)),
        };
        assert_eq!(machine0.current_uri(), "http://example.com:80/api?k=1");
        assert_eq!(dispatch0.protocol_hint, ProtocolHint::AdaptiveH2c);
        assert_eq!(
            dispatch0.request.headers()[http::header::HOST],
            "example.com:80"
        );
        assert_eq!(dispatch0.request.headers()[COOKIE], "plain=1");
        assert!(
            !dispatch0.request.headers().contains_key(AUTHORIZATION),
            "non-loopback http:// must not send .netrc credentials"
        );
        let resp0 = http::Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(M::empty_body())
            .unwrap();
        assert!(matches!(
            machine0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp0,
                machine0.current_uri().clone(),
            )))),
            ExecuteAction::Finish { result: Ok(_), .. }
        ));

        // RetryMachine queues the finalized cleartext snapshot before backoff.
        assert_eq!(
            finalized.lock().unwrap().try_start_configured_retry(),
            Some(1)
        );

        // During backoff, a separate HTTPS response teaches HSTS for example.com.
        let mut hsts_headers = HeaderMap::new();
        hsts_headers.insert(
            http::header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=3600"),
        );
        hsts.store_from_response("example.com", &hsts_headers);

        // Attempt 1: finalized snapshot upgrades to https://example.com:443/api?k=1.
        let mut machine1 = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: "http://example.com:80/api?k=1".parse().unwrap(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::AdaptiveH2c,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: Some("frag".to_owned()),
                finalized_request: Some(&finalized),
                retry_peers: None,
            },
        );
        let sig1 = match machine1.step(ExecuteEvent::Start) {
            ExecuteAction::SignRequest(action) => action.signature,
            other => panic!("expected SignRequest on retry, got {}", action_name(&other)),
        };
        let signed1 = sig1.sign_local().now_or_never().unwrap().unwrap();
        let dispatch1 = match machine1.step(ExecuteEvent::Signed(Ok(signed1))) {
            ExecuteAction::Dispatch(dispatch) => dispatch,
            other => panic!("expected Dispatch on retry, got {}", action_name(&other)),
        };
        assert_eq!(machine1.current_uri(), "https://example.com:443/api?k=1");
        assert_eq!(
            dispatch1.protocol_hint,
            ProtocolHint::Auto,
            "upgraded HTTPS retry must exit AdaptiveH2c"
        );
        assert_eq!(
            dispatch1.request.headers()[http::header::HOST],
            "example.com:443",
            "auto-synthesized Host must update :80 -> :443"
        );
        let cookie_str = dispatch1.request.headers()[COOKIE].to_str().unwrap();
        assert!(cookie_str.contains("plain=1"), "cookie_str={cookie_str}");
        assert!(
            cookie_str.contains("secret=2"),
            "HTTPS retry must include Secure cookies; cookie_str={cookie_str}"
        );
        assert!(
            dispatch1.request.headers().contains_key(AUTHORIZATION),
            "HTTPS retry must apply .netrc credentials"
        );

        let bases = signed_bases.lock().unwrap();
        assert_eq!(bases.len(), 2);
        assert!(bases[0].contains("\"@scheme\": http\n"), "{}", bases[0]);
        assert!(
            bases[0].contains("\"host\": example.com:80\n"),
            "{}",
            bases[0]
        );
        assert!(bases[1].contains("\"@scheme\": https\n"), "{}", bases[1]);
        assert!(
            bases[1].contains("\"@target-uri\": https://example.com:443/api?k=1\n"),
            "{}",
            bases[1]
        );
        assert!(
            bases[1].contains("\"host\": example.com:443\n"),
            "{}",
            bases[1]
        );
        drop(bases);

        // If Attempt 1 also gets 503, Attempt 2 stays on the persisted https:// snapshot.
        let resp1 = http::Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(M::empty_body())
            .unwrap();
        assert!(matches!(
            machine1.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp1,
                machine1.current_uri().clone(),
            )))),
            ExecuteAction::Finish { result: Ok(_), .. }
        ));
        assert_eq!(
            finalized.lock().unwrap().try_start_configured_retry(),
            Some(2)
        );

        let mut machine2 = ExecuteMachine::<_, M>::new(
            &core,
            ExecuteInput::<M> {
                method: Method::GET,
                original_uri: "http://example.com:80/api?k=1".parse().unwrap(),
                headers: HeaderMap::new(),
                body: None,
                version: None,
                timeouts: AttemptTimeouts::default(),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: None,
                protocol_hint: ProtocolHint::AdaptiveH2c,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: Some("frag".to_owned()),
                finalized_request: Some(&finalized),
                retry_peers: None,
            },
        );
        let sig2 = match machine2.step(ExecuteEvent::Start) {
            ExecuteAction::SignRequest(action) => action.signature,
            other => panic!(
                "expected SignRequest on attempt 2, got {}",
                action_name(&other)
            ),
        };
        let signed2 = sig2.sign_local().now_or_never().unwrap().unwrap();
        let dispatch2 = match machine2.step(ExecuteEvent::Signed(Ok(signed2))) {
            ExecuteAction::Dispatch(dispatch) => dispatch,
            other => panic!(
                "expected Dispatch on attempt 2, got {}",
                action_name(&other)
            ),
        };
        assert_eq!(machine2.current_uri(), "https://example.com:443/api?k=1");
        assert_eq!(dispatch2.protocol_hint, ProtocolHint::Auto);
        assert_eq!(
            dispatch2.request.headers()[http::header::HOST],
            "example.com:443"
        );
    }

    run::<SendMode>();
    run::<LocalMode>();
}

#[test]
fn hsts_retry_upgrade_preserves_non_80_port_and_custom_vhost_host_header() {
    fn run<M: ExecutionMode>() {
        for (raw_uri, custom_host, expected_uri, expected_host) in [
            (
                "http://example.com:8080/item",
                Some("vhost.internal"),
                "https://example.com:8080/item",
                Some("vhost.internal"),
            ),
            (
                "http://example.com:80/item",
                Some("vhost.internal"),
                "https://example.com:443/item",
                Some("vhost.internal"),
            ),
            (
                "http://example.com:80/item",
                Some("EXAMPLE.COM:80"),
                "https://example.com:443/item",
                Some("example.com:443"),
            ),
            (
                "http://example.com/item",
                None,
                "https://example.com/item",
                None,
            ),
        ] {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            let mut headers = HeaderMap::new();
            if let Some(host) = custom_host {
                headers.insert(http::header::HOST, HeaderValue::from_str(host).unwrap());
            }

            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: raw_uri.parse().unwrap(),
                    headers: headers.clone(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let resp0 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    m0.current_uri().clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));
            drop(m0);

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: raw_uri.parse().unwrap(),
                    headers,
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch on upgraded retry");
            };
            assert_eq!(m1.current_uri(), expected_uri);
            assert_eq!(
                d1.request
                    .headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok()),
                expected_host,
                "case {raw_uri} / {custom_host:?}"
            );
        }
    }

    run::<SendMode>();
    run::<LocalMode>();
}

#[test]
fn hsts_retry_upgrade_isolates_http_cache_validators_and_stale_if_error() {
    fn run<M: ExecutionMode>() {
        let http_uri: Uri = "http://example.com/item".parse().unwrap();
        let https_uri: Uri = "https://example.com/item".parse().unwrap();
        let caller_ims = "Mon, 01 Jan 2024 00:00:00 GMT";

        // Subcase A: stale http:// cache entry must NOT revalidate or leak into https://;
        // stale https:// entry supplies its own ETag while cleartext Last-Modified is stripped.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let cache = HttpCache::new();
            let mut stale_http = HeaderMap::new();
            stale_http.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("max-age=0, stale-if-error=60"),
            );
            stale_http.insert(ETAG, HeaderValue::from_static("\"http-v1\""));
            stale_http.insert(
                http::header::LAST_MODIFIED,
                HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
            );
            cache.store(
                &Method::GET,
                &http_uri,
                StatusCode::OK,
                &stale_http,
                &Bytes::from_static(b"http-stale"),
                &HeaderMap::new(),
            );
            let mut stale_https = HeaderMap::new();
            stale_https.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("max-age=0, stale-if-error=60"),
            );
            stale_https.insert(ETAG, HeaderValue::from_static("\"https-v2\""));
            cache.store(
                &Method::GET,
                &https_uri,
                StatusCode::OK,
                &stale_https,
                &Bytes::from_static(b"https-stale"),
                &HeaderMap::new(),
            );
            core.cache = Some(cache.into_attached());

            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 0");
            };
            assert_eq!(d0.request.headers()[IF_NONE_MATCH], "\"http-v1\"");
            assert_eq!(
                d0.request.headers()[http::header::IF_MODIFIED_SINCE],
                "Mon, 01 Jan 2024 00:00:00 GMT"
            );

            // 429 is retryable and does not trigger stale-if-error.
            let resp0 = http::Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 1");
            };
            assert_eq!(m1.current_uri(), &https_uri);
            assert_eq!(
                d1.request.headers()[IF_NONE_MATCH],
                "\"https-v2\"",
                "must replace http:// cache ETag with https:// cache ETag"
            );
            assert!(
                !d1.request
                    .headers()
                    .contains_key(http::header::IF_MODIFIED_SINCE),
                "must strip http:// cache-injected If-Modified-Since on HSTS upgrade"
            );
            let resp1 = http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(M::empty_body())
                .unwrap();
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = m1.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                resp1,
                https_uri.clone(),
            ))))
            else {
                panic!("expected 304 CacheRevalidated finish");
            };
            assert_eq!(pending.source, ResponseSource::CacheRevalidated);
            let body = pending
                .response
                .into_body()
                .collect()
                .now_or_never()
                .unwrap()
                .unwrap()
                .to_bytes();
            assert_eq!(body, Bytes::from_static(b"https-stale"));
        }

        // Subcase D: caller-supplied conditional headers (cache Miss) are preserved verbatim.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            core.cache = Some(HttpCache::new().into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let mut req_headers = HeaderMap::new();
            req_headers.insert(
                http::header::IF_MODIFIED_SINCE,
                HeaderValue::from_static(caller_ims),
            );
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: req_headers.clone(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let resp0 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));
            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);
            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: req_headers,
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 1");
            };
            assert_eq!(m1.current_uri(), &https_uri);
            assert_eq!(
                d1.request.headers()[http::header::IF_MODIFIED_SINCE],
                caller_ims,
                "caller-supplied conditional header must be preserved across HSTS upgrade"
            );
        }

        // Subcase B: when https:// misses cache, http:// validators and stale-if-error
        // must both be dropped (no cleartext body served on HTTPS transport error).
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let cache = HttpCache::new();
            let mut stale_http = HeaderMap::new();
            stale_http.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("max-age=0, stale-if-error=60"),
            );
            stale_http.insert(ETAG, HeaderValue::from_static("\"http-only\""));
            cache.store(
                &Method::GET,
                &http_uri,
                StatusCode::OK,
                &stale_http,
                &Bytes::from_static(b"cleartext-stale"),
                &HeaderMap::new(),
            );
            core.cache = Some(cache.into_attached());

            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 0");
            };
            assert_eq!(d0.request.headers()[IF_NONE_MATCH], "\"http-only\"");
            let resp0 = http::Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 1");
            };
            assert_eq!(m1.current_uri(), &https_uri);
            assert!(
                !d1.request.headers().contains_key(IF_NONE_MATCH),
                "cleartext cache validator must be stripped on HSTS upgrade"
            );
            let err = AioductError::Io(crate::error::IoError::new(
                std::io::ErrorKind::ConnectionReset,
                "https reset",
            ));
            assert!(
                matches!(
                    m1.step(ExecuteEvent::Dispatched(Err(err))),
                    ExecuteAction::Finish { result: Err(_), .. }
                ),
                "cleartext stale-if-error entry must never satisfy an HTTPS retry"
            );
        }

        // Subcase C: fresh https:// cache hit short-circuits the upgraded retry without dispatch.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let cache = HttpCache::new();
            let mut fresh_https = HeaderMap::new();
            fresh_https.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
            cache.store(
                &Method::GET,
                &https_uri,
                StatusCode::OK,
                &fresh_https,
                &Bytes::from_static(b"https-fresh-hit"),
                &HeaderMap::new(),
            );
            core.cache = Some(cache.into_attached());

            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let resp0 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = m1.step(ExecuteEvent::Start)
            else {
                panic!("expected fresh HTTPS CacheHit");
            };
            assert_eq!(pending.source, ResponseSource::CacheHit);
            let body = pending
                .response
                .into_body()
                .collect()
                .now_or_never()
                .unwrap()
                .unwrap()
                .to_bytes();
            assert_eq!(body, Bytes::from_static(b"https-fresh-hit"));
        }
    }

    run::<SendMode>();
    run::<LocalMode>();
}

#[test]
fn hsts_retry_upgrade_clears_cleartext_digest_on_backoff_and_401_drain() {
    fn run<M: ExecutionMode>() {
        let http_uri: Uri = "http://example.com:80/secret".parse().unwrap();
        let https_uri: Uri = "https://example.com:443/secret".parse().unwrap();
        let digest_header =
            "Digest realm=\"r\", nonce=\"cleartext-nonce\", qop=\"auth\", algorithm=SHA-256";
        let tls_digest_header =
            "Digest realm=\"r\", nonce=\"tls-nonce\", qop=\"auth\", algorithm=SHA-256";

        // Configured retry after backoff: cleartext 401 Digest answered -> 503 -> HSTS learned
        // during backoff -> upgraded retry MUST strip cleartext-derived Digest Authorization and
        // challenge.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            core.digest_auth = Some(DigestAuth::new("alice".to_owned(), random_password()));

            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                3,
                None,
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let challenge_resp = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, digest_header)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    challenge_resp,
                    http_uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            let ExecuteAction::Dispatch(auth_dispatch) =
                m0.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected authenticated Digest dispatch");
            };
            assert!(
                auth_dispatch.request.headers()[AUTHORIZATION]
                    .to_str()
                    .unwrap()
                    .starts_with("Digest ")
            );
            let resp_503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp_503,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(2)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(upgraded_dispatch) = m1.step(ExecuteEvent::Start) else {
                panic!("expected upgraded Dispatch");
            };
            assert_eq!(m1.current_uri(), &https_uri);
            assert!(
                !upgraded_dispatch
                    .request
                    .headers()
                    .contains_key(AUTHORIZATION),
                "cleartext-originated Digest Authorization must not be sent over HTTPS"
            );
        }

        // Configured retry preserves caller-supplied Bearer Authorization when no Digest
        // challenge occurred.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let mut req_headers = HeaderMap::new();
            req_headers.insert(
                AUTHORIZATION,
                HeaderValue::from_static("Bearer caller-token"),
            );
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: req_headers.clone(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let resp_503 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp_503,
                    http_uri.clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));
            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);
            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: req_headers,
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected upgraded Dispatch");
            };
            assert_eq!(m1.current_uri(), &https_uri);
            assert_eq!(d1.request.headers()[AUTHORIZATION], "Bearer caller-token");
        }

        // In-attempt Digest 401 body drain: HSTS learned while draining cleartext 401 Digest body
        // (even with RedirectPolicy::None and AdaptiveH2c) upgrades to HTTPS without cleartext
        // Digest Authorization, exits AdaptiveH2c, commits permit, and answers a subsequent
        // TLS-protected 401 Digest challenge cleanly.
        {
            let mut core = empty_core();
            core.redirect_policy = RedirectPolicy::none();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            core.digest_auth = Some(DigestAuth::new("alice".to_owned(), random_password()));

            let budget = RetryBudget::new(3, 0);
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                3,
                Some(budget.clone()),
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::AdaptiveH2c,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 0");
            };
            assert_eq!(d0.protocol_hint, ProtocolHint::AdaptiveH2c);
            let cleartext_401 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, digest_header)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    cleartext_401,
                    http_uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert_eq!(budget.available(), 2);

            // HSTS learned during 401 body drain!
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let ExecuteAction::Dispatch(d_https) = m0.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected upgraded HTTPS Dispatch after 401 drain");
            };
            assert_eq!(m0.current_uri(), &https_uri);
            assert_eq!(d_https.protocol_hint, ProtocolHint::Auto);
            assert!(
                !d_https.request.headers().contains_key(AUTHORIZATION),
                "must discard cleartext 401 Digest challenge when upgrading to HTTPS"
            );
            assert_eq!(finalized.lock().unwrap().retry_attempt(), 1);
            assert_eq!(budget.available(), 2);

            // Genuine TLS-protected 401 Digest challenge over HTTPS is answered normally.
            let tls_401 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, tls_digest_header)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    tls_401,
                    https_uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            let ExecuteAction::Dispatch(d_tls_auth) = m0.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected TLS Digest Dispatch");
            };
            assert_eq!(m0.current_uri(), &https_uri);
            let auth = d_tls_auth.request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap();
            assert!(auth.contains("nonce=\"tls-nonce\""), "auth={auth}");
            assert_eq!(finalized.lock().unwrap().retry_attempt(), 2);
            assert_eq!(budget.available(), 1);
        }

        // In-attempt Digest 401 drain refunds RetryBudget if a fresh HTTPS cache hit satisfies
        // the upgraded retry without dispatching.
        {
            let mut core = empty_core();
            core.redirect_policy = RedirectPolicy::none();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            core.digest_auth = Some(DigestAuth::new("alice".to_owned(), random_password()));
            let cache = HttpCache::new();
            let mut fresh = HeaderMap::new();
            fresh.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
            cache.store(
                &Method::GET,
                &https_uri,
                StatusCode::OK,
                &fresh,
                &Bytes::from_static(b"cached-https"),
                &HeaderMap::new(),
            );
            core.cache = Some(cache.into_attached());

            let budget = RetryBudget::new(2, 0);
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                Some(budget.clone()),
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: http_uri.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let cleartext_401 = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, digest_header)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    cleartext_401,
                    http_uri.clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert_eq!(budget.available(), 1);
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);
            let ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } = m0.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected fresh HTTPS cache hit");
            };
            assert_eq!(pending.source, ResponseSource::CacheHit);
            assert_eq!(
                budget.available(),
                2,
                "uncommitted Digest permit must refund budget when no wire retry occurs"
            );
        }
    }

    run::<SendMode>();
    run::<LocalMode>();
}

#[test]
fn hsts_retry_upgrade_reconciles_force_addr_redirected_hop_and_one_shot_body() {
    fn run<M: ExecutionMode>() {
        let pinned: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        // 1. force_addr: cleared when client_side_load_balancing == true, preserved when false.
        for lb in [false, true] {
            let mut core = empty_core();
            core.client_side_load_balancing = lb;
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));
            let mut peers = crate::pool::RetryPeers::default();

            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: "http://example.com/lb".parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: Some(pinned),
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: Some(&mut peers),
                },
            );
            let ExecuteAction::Dispatch(d0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 0");
            };
            assert_eq!(d0.force_addr, Some(pinned));
            let resp0 = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    resp0,
                    m0.current_uri().clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));
            drop(m0);

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("example.com", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: "http://example.com/lb".parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: Some(pinned),
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: Some(&mut peers),
                },
            );
            let ExecuteAction::Dispatch(d1) = m1.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 1");
            };
            assert_eq!(m1.current_uri(), "https://example.com/lb");
            assert_eq!(
                d1.force_addr,
                if lb { None } else { Some(pinned) },
                "lb={lb}"
            );
        }

        // 2. Post-redirect retry upgrades only the finalized target hop.
        {
            let mut core = empty_core();
            core.redirect_policy = RedirectPolicy::limited(2);
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.clone().into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: "http://origin.example/start".parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m0.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let redirect_resp = http::Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "http://target.example:80/final")
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    redirect_resp,
                    m0.current_uri().clone(),
                )))),
                ExecuteAction::DiscardBody(_)
            ));
            assert!(matches!(
                m0.step(ExecuteEvent::BodyDiscarded(Ok(0))),
                ExecuteAction::Dispatch(_)
            ));
            // resolve_redirect normalizes default port :80 on http:// URIs.
            assert_eq!(m0.current_uri(), "http://target.example/final");
            let fail_resp = http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(M::empty_body())
                .unwrap();
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(Response::from_boxed(
                    fail_resp,
                    m0.current_uri().clone(),
                )))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600"),
            );
            hsts.store_from_response("target.example", &hsts_headers);

            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::GET,
                    original_uri: "http://origin.example/start".parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: None,
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            assert!(matches!(
                m1.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            assert_eq!(
                m1.current_uri(),
                "https://target.example/final",
                "retry must upgrade the finalized redirect hop directly"
            );
        }

        // 3. One-shot streaming upload never records a replay snapshot even with HSTS enabled.
        {
            let mut core = empty_core();
            let hsts = HstsStore::new();
            core.hsts = Some(hsts.into_attached());
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::POST,
                BodyReplayability::OneShot,
                2,
                None,
            ));
            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                ExecuteInput::<M> {
                    method: Method::POST,
                    original_uri: "http://example.com/upload".parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: Some(RequestBody::Streaming(
                        crate::body::StreamingBody::<M>::from_box_body(M::full_body(
                            Bytes::from_static(b"streamed"),
                        )),
                    )),
                    version: None,
                    timeouts: AttemptTimeouts::default(),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                    force_addr: None,
                    protocol_hint: ProtocolHint::Auto,
                    extended_connect_protocol: None,
                    automatic_content_digest: false,
                    original_fragment: None,
                    finalized_request: Some(&finalized),
                    retry_peers: None,
                },
            );
            let ExecuteAction::Dispatch(d0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected Dispatch 0");
            };
            assert_eq!(d0.body_replayability, BodyReplayability::OneShot);
            assert!(
                !finalized.lock().unwrap().has_replay_snapshot(),
                "one-shot upload must not record a replay snapshot"
            );
            assert!(
                finalized
                    .lock()
                    .unwrap()
                    .try_start_configured_retry()
                    .is_none()
            );
        }
    }

    run::<SendMode>();
    run::<LocalMode>();
}

#[test]
fn execute_machine_enforces_cross_origin_and_downgrade_auth_boundaries_across_redirects_and_replays()
 {
    fn input_for<'a, M: ExecutionMode>(
        uri: &str,
        finalized: Option<&'a Mutex<FinalizedRequestState>>,
    ) -> ExecuteInput<'a, M> {
        ExecuteInput::<M> {
            method: Method::GET,
            original_uri: uri.parse().unwrap(),
            headers: HeaderMap::new(),
            body: None,
            version: None,
            timeouts: AttemptTimeouts::default(),
            read_timeout: None,
            no_decompression: false,
            bypass_cache: false,
            force_addr: None,
            protocol_hint: ProtocolHint::Auto,
            extended_connect_protocol: None,
            automatic_content_digest: false,
            original_fragment: None,
            finalized_request: finalized,
            retry_peers: None,
        }
    }

    fn resp_for<M: ExecutionMode>(
        status: StatusCode,
        headers: &[(&str, &str)],
        uri: &Uri,
    ) -> Response<ResponseBody<M>> {
        let mut builder = http::Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        Response::from_boxed(builder.body(M::empty_body()).unwrap(), uri.clone())
    }

    fn follow_redirect<M: ExecutionMode>(
        machine: &mut ExecuteMachine<'_, (), M>,
        location: &str,
    ) -> super::super::execute_machine::PreparedDispatch<M> {
        let redir = resp_for::<M>(
            StatusCode::FOUND,
            &[(LOCATION.as_str(), location)],
            machine.current_uri(),
        );
        assert!(matches!(
            machine.step(ExecuteEvent::Dispatched(Ok(redir))),
            ExecuteAction::DiscardBody(_)
        ));
        match machine.step(ExecuteEvent::BodyDiscarded(Ok(0))) {
            ExecuteAction::Dispatch(dispatch) => dispatch,
            _ => panic!("expected redirect Dispatch to {location}"),
        }
    }

    fn assert_401_refused<M: ExecutionMode>(
        machine: &mut ExecuteMachine<'_, (), M>,
        digest_header: &str,
        context: &str,
    ) {
        let challenge = resp_for::<M>(
            StatusCode::UNAUTHORIZED,
            &[(WWW_AUTHENTICATE.as_str(), digest_header)],
            machine.current_uri(),
        );
        match machine.step(ExecuteEvent::Dispatched(Ok(challenge))) {
            ExecuteAction::Finish {
                result: Ok(pending),
                ..
            } => assert_eq!(pending.response.status(), StatusCode::UNAUTHORIZED),
            _ => panic!("{context}: 401 Digest must return directly without retry"),
        }
    }

    fn run<M: ExecutionMode>() {
        let digest_header = r#"Digest realm="api", nonce="nonce-1", qop="auth", algorithm=SHA-256"#;

        // 1. Same-origin redirect still answers 401 Digest automatically.
        {
            let mut core = empty_core();
            core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            let mut machine =
                ExecuteMachine::<_, M>::new(&core, input_for("https://origin.example/start", None));
            assert!(matches!(
                machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let _ = follow_redirect(&mut machine, "/protected");
            let challenge = resp_for::<M>(
                StatusCode::UNAUTHORIZED,
                &[(WWW_AUTHENTICATE.as_str(), digest_header)],
                machine.current_uri(),
            );
            assert!(matches!(
                machine.step(ExecuteEvent::Dispatched(Ok(challenge))),
                ExecuteAction::DiscardBody(_)
            ));
            let ExecuteAction::Dispatch(retry) = machine.step(ExecuteEvent::BodyDiscarded(Ok(0)))
            else {
                panic!("expected same-origin Digest retry Dispatch");
            };
            let auth = retry
                .request
                .headers()
                .get(AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(auth.contains("nc=00000001"), "{auth}");
            assert!(auth.contains(r#"uri="/protected""#), "{auth}");
        }

        // 2. Cross-origin redirect refuses 401 Digest challenge directly.
        {
            let mut core = empty_core();
            core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            let mut machine =
                ExecuteMachine::<_, M>::new(&core, input_for("https://origin.example/start", None));
            assert!(matches!(
                machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let _ = follow_redirect(&mut machine, "https://evil.example/trap");
            assert_401_refused(&mut machine, digest_header, "cross-origin");
        }

        // 3. Cross-origin bounce-back (origin -> evil -> origin) stays locked out of Digest auth.
        {
            let mut core = empty_core();
            core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            let mut machine =
                ExecuteMachine::<_, M>::new(&core, input_for("https://origin.example/start", None));
            assert!(matches!(
                machine.step(ExecuteEvent::Start),
                ExecuteAction::Dispatch(_)
            ));
            let _ = follow_redirect(&mut machine, "https://evil.example/bounce");
            let _ = follow_redirect(&mut machine, "https://origin.example/protected");
            assert_401_refused(&mut machine, digest_header, "bounce-back");
        }

        // 4. Cross-origin redirect + 503 configured retry AND 421 Misdirected Request recovery
        //    both preserve crossed_origin on FinalizedRequestSnapshot so Digest 401 challenges
        //    and netrc default credentials stay suppressed across replays.
        for is_421_recovery in [false, true] {
            let mut core = empty_core();
            core.digest_auth = Some(DigestAuth::new("alice".into(), random_password()));
            core.netrc = Some(Netrc::parse(
                "machine origin.example login orig password opass\n\
                 default login def password dpass\n",
            ));
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            let mut m0 = ExecuteMachine::<_, M>::new(
                &core,
                input_for("https://origin.example/start", Some(&finalized)),
            );
            let ExecuteAction::Dispatch(hop0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected hop0 Dispatch");
            };
            assert!(hop0.request.headers().contains_key(AUTHORIZATION));

            let hop1 = follow_redirect(&mut m0, "https://unlisted.example/target");
            assert!(
                !hop1.request.headers().contains_key(AUTHORIZATION),
                "netrc default must be suppressed on cross-origin redirect"
            );
            let status = if is_421_recovery {
                StatusCode::MISDIRECTED_REQUEST
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            let retryable = resp_for::<M>(status, &[], m0.current_uri());
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(retryable))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            let attempt = finalized
                .lock()
                .unwrap()
                .try_start_configured_retry()
                .unwrap();
            if is_421_recovery {
                finalized.lock().unwrap().record_421_recovery(
                    attempt,
                    Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                );
            }
            let mut m1 = ExecuteMachine::<_, M>::new(
                &core,
                input_for("https://origin.example/start", Some(&finalized)),
            );
            let ExecuteAction::Dispatch(replay_dispatch) = m1.step(ExecuteEvent::Start) else {
                panic!("expected replay Dispatch");
            };
            assert!(
                !replay_dispatch
                    .request
                    .headers()
                    .contains_key(AUTHORIZATION),
                "netrc default must stay suppressed on replay (is_421_recovery={is_421_recovery})"
            );
            assert_401_refused(
                &mut m1,
                digest_header,
                if is_421_recovery {
                    "cross-origin 421 recovery"
                } else {
                    "cross-origin 503 replay"
                },
            );
        }

        // 5. HTTPS->HTTP downgrade and remote HTTP->loopback HTTP both block explicit
        //    machine 127.0.0.1 on the redirected hop and across configured replays.
        for start_uri in ["https://origin.example/start", "http://evil.example/start"] {
            let mut core = empty_core();
            core.netrc = Some(Netrc::parse(
                "machine origin.example login orig password opass\n\
                 machine 127.0.0.1 login local password lpass\n\
                 default login def password dpass\n",
            ));
            let finalized = Mutex::new(FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                2,
                None,
            ));

            let mut m0 = ExecuteMachine::<_, M>::new(&core, input_for(start_uri, Some(&finalized)));
            let ExecuteAction::Dispatch(hop0) = m0.step(ExecuteEvent::Start) else {
                panic!("expected hop0 Dispatch for {start_uri}");
            };
            assert_eq!(
                hop0.request.headers().contains_key(AUTHORIZATION),
                start_uri.starts_with("https://"),
                "{start_uri}"
            );

            let hop1 = follow_redirect(&mut m0, "http://127.0.0.1:8080/downgraded");
            assert!(
                !hop1.request.headers().contains_key(AUTHORIZATION),
                "{start_uri} -> loopback must block explicit loopback netrc machine"
            );
            let unavailable = resp_for::<M>(StatusCode::SERVICE_UNAVAILABLE, &[], m0.current_uri());
            assert!(matches!(
                m0.step(ExecuteEvent::Dispatched(Ok(unavailable))),
                ExecuteAction::Finish { result: Ok(_), .. }
            ));

            assert_eq!(
                finalized.lock().unwrap().try_start_configured_retry(),
                Some(1)
            );
            let mut m1 = ExecuteMachine::<_, M>::new(&core, input_for(start_uri, Some(&finalized)));
            let ExecuteAction::Dispatch(replay_dispatch) = m1.step(ExecuteEvent::Start) else {
                panic!("expected replay Dispatch for {start_uri}");
            };
            assert!(
                !replay_dispatch
                    .request
                    .headers()
                    .contains_key(AUTHORIZATION),
                "{start_uri} -> loopback must keep blocking loopback netrc machine on replay"
            );
        }
    }

    run::<SendMode>();
    run::<LocalMode>();
}
