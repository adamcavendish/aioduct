//! Thin internal fuzz facade for `client::request_replay`.
//!
//! Keeps [`ReplayableRequestHead`], `replay_request`, [`RetryDispatch`], and
//! [`RejectedAlias`] crate-private behind opaque wrappers.

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use http::header::HeaderMap;
use http::request::Parts;
use http::{Extensions, Method, Request, Uri};

use super::request_replay::{ReplayableRequestHead, replay_request};
use super::{HttpEngineCore, RetryDispatch};
use crate::Protocol;
use crate::address_family::AddressFamily;
use crate::core::entropy::SplitMix64;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeCache;
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, Interest, NoopConnectionObservation, NoopRequestObservation, Observer,
    RequestAttemptCounter, RequestInfo, RequestObservationHandle,
};
use crate::pool::{ConnectionPool, ProtocolHint, RejectedAlias};
use crate::redirect::RedirectPolicy;
use crate::runtime::RuntimeCompletion;

struct FuzzAttemptObserver;

impl Observer for FuzzAttemptObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (Interest::ATTEMPT, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

/// Guard keeping the request observation handle alive across replay checks.
pub struct FuzzOwnedExtGuard {
    _handle: Option<RequestObservationHandle>,
}

/// Insert all crate-owned replayable extensions onto `req`.
pub fn insert_owned_replay_extensions<B>(req: &mut Request<B>) -> FuzzOwnedExtGuard {
    req.extensions_mut().insert(RetryDispatch::default());
    req.extensions_mut()
        .insert(Arc::new(RejectedAlias::for_test("alias.example")));
    let handle = RequestObservationHandle::new(
        &FuzzAttemptObserver,
        RequestInfo {
            method: req.method(),
            initial_uri: req.uri(),
        },
        None,
    );
    if let Some(ref h) = handle {
        if let Some(counter) = h.attempt_counter() {
            req.extensions_mut().insert(counter);
        }
        if let Some(obs) = h.attempt_observer() {
            req.extensions_mut().insert(obs);
        }
    }
    req.extensions_mut().insert(ProtocolHint::H2c);
    req.extensions_mut()
        .insert(Protocol::from_static("websocket"));
    FuzzOwnedExtGuard { _handle: handle }
}

/// Return whether every crate-owned replayable extension survived replay.
pub fn has_all_owned_replay_extensions(extensions: &Extensions) -> bool {
    extensions.get::<ProtocolHint>() == Some(&ProtocolHint::H2c)
        && extensions.get::<Protocol>().map(Protocol::as_str) == Some("websocket")
        && extensions.get::<RetryDispatch>().is_some()
        && extensions.get::<Arc<RejectedAlias>>().is_some()
        && extensions.get::<RequestAttemptCounter>().is_some()
        && extensions.get::<AttemptObserver>().is_some()
}

/// Opaque wrapper around `ReplayableRequestHead`.
#[derive(Clone)]
pub struct FuzzReplayHead(ReplayableRequestHead);

impl FuzzReplayHead {
    /// Capture the replayable head of `req`.
    pub fn capture<B: http_body::Body>(req: &Request<B>) -> Self {
        Self(ReplayableRequestHead::capture(req))
    }

    /// Return the captured request method.
    pub fn method(&self) -> &Method {
        self.0.method()
    }

    /// Return the captured request URI.
    pub fn uri(&self) -> &Uri {
        self.0.uri()
    }

    /// Borrow the captured request headers.
    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }

    /// Mutably borrow the captured request headers.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.0.headers_mut()
    }

    /// Replay the captured head in `SendMode` and return its request parts.
    pub fn replay_send(self, body: Option<&Bytes>) -> Parts {
        replay_request::<SendMode>(self.0, body).into_parts().0
    }

    /// Replay the captured head in `LocalMode` and return its request parts.
    pub fn replay_local(self, body: Option<&Bytes>) -> Parts {
        replay_request::<LocalMode>(self.0, body).into_parts().0
    }
}

const FUZZ_ENTROPY_SEED: u64 = 0xF100_F022_0000_0001;

thread_local! {
    static FUZZ_RNG: std::cell::Cell<SplitMix64> =
        const { std::cell::Cell::new(SplitMix64::new(FUZZ_ENTROPY_SEED)) };
}

fn fuzz_deterministic_random(dest: &mut [u8]) -> Result<(), AioductError> {
    FUZZ_RNG.with(|cell| {
        let mut rng = cell.get();
        rng.fill_bytes(dest);
        cell.set(rng);
    });
    Ok(())
}

pub(super) fn build_empty_core<R: RuntimeCompletion, B: 'static>(
    no_reuse: bool,
    without_reaper: bool,
    seed: u64,
) -> HttpEngineCore<B> {
    FUZZ_RNG.with(|cell| cell.set(SplitMix64::new(seed)));
    let clock = crate::clock::MonoClock::for_runtime::<R>();
    let pool = ConnectionPool::new_with_clock(clock);
    let pool = if without_reaper {
        pool.without_reaper()
    } else {
        pool
    };
    #[cfg(all(feature = "http3", feature = "rustls"))]
    let alt_svc_cache = crate::alt_svc::AltSvcCache::new_with_clock(clock);
    HttpEngineCore {
        clock,
        pool,
        wall_now: R::system_time,
        fill_random: fuzz_deterministic_random,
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
        no_connection_reuse: no_reuse,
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
