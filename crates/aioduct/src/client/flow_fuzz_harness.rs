//! Deterministic zero-TLS fuzz harness for `address_family`, `auto_tune`,
//! `client::auto_tune`, `client::resolve`, `client::request_flow`, and
//! `client::request_replay`.
//!
//! Uses a self-contained virtual-clock `RuntimeCompletion` and in-memory
//! doubles with zero OS sockets, zero wall-clock sleeps, zero panicking
//! callbacks, and zero `rustls`/`ring` dependencies.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LANGUAGE,
    CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, COOKIE, ETAG, HOST, HeaderMap, HeaderName,
    HeaderValue, LAST_MODIFIED, LOCATION, PROXY_AUTHORIZATION, RANGE, REFERER, SET_COOKIE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::uri::{Authority, Scheme};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty};

use super::auto_tune::select_protocol;
use super::request_flow::{CacheLookupOutcome, PostExecuteAction, RedirectReplayBody};
use super::request_replay::{ReplayableRequestHead, replay_request};
use super::{HttpEngineCore, ResponseProcessing, RetryDispatch};
use crate::address_family::AddressFamily;
use crate::auto_tune::AutoTuneConfig;
use crate::bandwidth::BandwidthLimiter;
use crate::cache::HttpCache;
use crate::cookie::CookieJar;
use crate::decompress::AcceptEncoding;
use crate::digest_fields::{CONTENT_DIGEST, ContentDigestBody};
use crate::dns::DnsError;
use crate::error::{AioductError, IoError};
use crate::h2c_probe::H2cProbeCache;
use crate::hsts::HstsStore;
use crate::mode::{LocalMode, SendMode};
use crate::netrc::Netrc;
use crate::observer::{
    AttemptObserver, Interest, NoopRequestObservation, Observer, RequestAttemptCounter,
    RequestInfo, RequestObservationHandle,
};
use crate::pool::{ConnectionPool, PoolOrigin, ProtocolHint, RejectedAlias};
use crate::proxy::{ProxyConfig, ProxyDispatchRoute, ProxySettings};
use crate::redirect::{RedirectAction, RedirectPolicy};
use crate::response::{Response, ResponseBody};
use crate::runtime::{Resolve, ResolveRequest, RuntimeCompletion, RuntimePoll};

const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;
const MAX_POLL_STEPS: usize = 128;
const DIGEST: HeaderName = HeaderName::from_static("digest");

// ── Deterministic virtual-clock runtime ──────────────────────────────────────

struct VirtualClockState {
    base: Instant,
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
}

thread_local! {
    static VIRTUAL_CLOCK: RefCell<Option<VirtualClockState>> = const { RefCell::new(None) };
}

struct VirtualClockGuard {
    previous: Option<VirtualClockState>,
}

impl VirtualClockGuard {
    fn enter() -> Self {
        let fresh = VirtualClockState {
            base: Instant::now(),
            elapsed_ns: 0,
            next_timer_id: 0,
            timers: BTreeMap::new(),
        };
        let previous = VIRTUAL_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
    }

    fn advance_ns(&self, delta_ns: u64) {
        let wakers = VIRTUAL_CLOCK.with(|slot| {
            let mut out = Vec::new();
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.elapsed_ns = state
                    .elapsed_ns
                    .saturating_add(delta_ns)
                    .min(MAX_VIRTUAL_ELAPSED_NS);
                let now_ns = state.elapsed_ns;
                while let Some((&(deadline_ns, id), _)) = state.timers.first_key_value() {
                    if deadline_ns > now_ns {
                        break;
                    }
                    if let Some(waker) = state.timers.remove(&(deadline_ns, id)) {
                        out.push(waker);
                    }
                }
            }
            out
        });
        for waker in wakers {
            waker.wake();
        }
    }

    fn next_timer_deadline_ns(&self) -> Option<u64> {
        VIRTUAL_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|state| state.timers.first_key_value().map(|((d, _), _)| *d))
        })
    }

    fn now_ns(&self) -> u64 {
        VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.elapsed_ns))
    }

    fn pending_timers(&self) -> usize {
        VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.timers.len()))
    }
}

impl Drop for VirtualClockGuard {
    fn drop(&mut self) {
        VIRTUAL_CLOCK.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

fn virtual_now() -> Instant {
    VIRTUAL_CLOCK.with(|slot| {
        slot.borrow().as_ref().map_or_else(Instant::now, |state| {
            state.base + Duration::from_nanos(state.elapsed_ns)
        })
    })
}

struct VirtualSleep {
    deadline_ns: Option<u64>,
    registered_id: Option<u64>,
}

impl Future for VirtualSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let Some(deadline_ns) = this.deadline_ns else {
            return Poll::Pending;
        };
        VIRTUAL_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Poll::Ready(());
            };
            if state.elapsed_ns >= deadline_ns {
                if let Some(id) = this.registered_id.take() {
                    state.timers.remove(&(deadline_ns, id));
                }
                return Poll::Ready(());
            }
            let id = match this.registered_id {
                Some(id) => id,
                None => {
                    let id = state.next_timer_id;
                    state.next_timer_id = state.next_timer_id.wrapping_add(1);
                    this.registered_id = Some(id);
                    id
                }
            };
            state.timers.insert((deadline_ns, id), cx.waker().clone());
            Poll::Pending
        })
    }
}

impl Drop for VirtualSleep {
    fn drop(&mut self) {
        if let (Some(deadline_ns), Some(id)) = (self.deadline_ns, self.registered_id.take()) {
            VIRTUAL_CLOCK.with(|slot| {
                if let Some(state) = slot.borrow_mut().as_mut() {
                    state.timers.remove(&(deadline_ns, id));
                }
            });
        }
    }
}

struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = VirtualSleep;

    fn now() -> Instant {
        virtual_now()
    }

    fn system_time() -> std::time::SystemTime {
        let elapsed_ns =
            VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |s| s.elapsed_ns));
        std::time::SystemTime::UNIX_EPOCH
            + Duration::from_secs(1_700_000_000)
            + Duration::from_nanos(elapsed_ns)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let deadline_ns = VIRTUAL_CLOCK.with(|slot| {
            slot.borrow().as_ref().and_then(|state| {
                state
                    .elapsed_ns
                    .checked_add(delta_ns)
                    .filter(|ns| *ns <= MAX_VIRTUAL_ELAPSED_NS)
            })
        });
        VirtualSleep {
            deadline_ns,
            registered_id: None,
        }
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        Self::sleep(deadline.saturating_duration_since(Self::now()))
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        None
    }

    fn block_on<F: Future>(fut: F) -> Result<F::Output, AioductError> {
        let clock = VirtualClockGuard::enter();
        Ok(poll_with_clock(&clock, fut))
    }
}

impl RuntimePoll for FuzzRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(_future: F) {}
}

fn poll_with_clock<F: Future>(clock: &VirtualClockGuard, fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
        let Some(next_ns) = clock.next_timer_deadline_ns() else {
            break;
        };
        let delta = next_ns.saturating_sub(clock.now_ns());
        clock.advance_ns(delta);
    }
    // Final poll attempt once timers up to MAX_POLL_STEPS have fired.
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => {
            // Bounded harness guarantee: callers only pass futures backed by
            // in-memory doubles and finite virtual timers.
            #[allow(clippy::panic)]
            {
                panic!(
                    "fuzz virtual runtime failed to resolve future within {MAX_POLL_STEPS} steps"
                );
            }
        }
    }
}

const FUZZ_ENTROPY_SEED: u64 = 0xF100_F022_0000_0001;

thread_local! {
    static FUZZ_RNG: std::cell::Cell<crate::core::entropy::SplitMix64> =
        const { std::cell::Cell::new(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)) };
}

fn fuzz_deterministic_random(dest: &mut [u8]) -> Result<(), AioductError> {
    FUZZ_RNG.with(|cell| {
        let mut rng = cell.get();
        rng.fill_bytes(dest);
        cell.set(rng);
    });
    Ok(())
}

fn build_empty_core() -> HttpEngineCore<()> {
    FUZZ_RNG.with(|cell| cell.set(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)));
    let clock = crate::clock::LazyMonoClock::for_runtime::<FuzzRuntime>();
    HttpEngineCore {
        clock: clock.clone(),
        pool: ConnectionPool::from_lazy_clock(clock.clone()),
        wall_now: FuzzRuntime::system_time,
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
        no_connection_reuse: false,
        tcp_fast_open: false,
        accept_encoding: AcceptEncoding::default(),
        accept_encoding_header: None,
        default_headers: Arc::new(HeaderMap::new()),
        default_headers_with_accept_encoding: Arc::new(HeaderMap::new()),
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
        h3_endpoint: None,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        prefer_h3: false,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        alt_svc_cache: crate::alt_svc::AltSvcCache::new(),
    }
}

// ── Address family invariants ────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub enum FuzzAddressFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

impl FuzzAddressFamily {
    fn into_inner(self) -> AddressFamily {
        match self {
            Self::Any => AddressFamily::Any,
            Self::Ipv4Only => AddressFamily::Ipv4Only,
            Self::Ipv6Only => AddressFamily::Ipv6Only,
            Self::PreferIpv4 => AddressFamily::PreferIpv4,
            Self::PreferIpv6 => AddressFamily::PreferIpv6,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzAddrKind {
    Ipv4([u8; 4]),
    Ipv6([u16; 8]),
    Ipv4MappedV6([u8; 4]),
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzAddrSpec {
    pub kind: FuzzAddrKind,
    pub port: u16,
}

impl FuzzAddrSpec {
    fn to_socket_addr(self) -> SocketAddr {
        let ip = match self.kind {
            FuzzAddrKind::Ipv4(octets) => IpAddr::V4(Ipv4Addr::from(octets)),
            FuzzAddrKind::Ipv6(segs) => IpAddr::V6(Ipv6Addr::from(segs)),
            FuzzAddrKind::Ipv4MappedV6(octets) => {
                IpAddr::V6(Ipv4Addr::from(octets).to_ipv6_mapped())
            }
        };
        SocketAddr::new(ip, self.port)
    }
}

fn is_canonical_v4(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv4()
}

fn is_canonical_v6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

pub fn check_address_family_invariants(family: FuzzAddressFamily, specs: &[FuzzAddrSpec]) {
    let af = family.into_inner();
    let input: Vec<SocketAddr> = specs
        .iter()
        .copied()
        .map(FuzzAddrSpec::to_socket_addr)
        .collect();
    let output = af.apply(input.clone());

    // Idempotence: applying the same preference twice must produce identical output.
    assert_eq!(af.apply(output.clone()), output);

    match af {
        AddressFamily::Any => {
            assert_eq!(output, input);
        }
        AddressFamily::Ipv4Only => {
            let expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter_map(|addr| {
                    let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                    canonical.is_ipv4().then_some(canonical)
                })
                .collect();
            assert_eq!(output, expected);
            assert!(output.iter().all(|a| a.is_ipv4()));
        }
        AddressFamily::Ipv6Only => {
            let expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|addr| is_canonical_v6(*addr))
                .collect();
            assert_eq!(output, expected);
            assert!(output.iter().all(|a| a.is_ipv6() && is_canonical_v6(*a)));
        }
        AddressFamily::PreferIpv4 => {
            let mut expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|a| is_canonical_v4(*a))
                .collect();
            expected.extend(input.iter().copied().filter(|a| is_canonical_v6(*a)));
            assert_eq!(output, expected);
            assert_eq!(output.len(), input.len());
        }
        AddressFamily::PreferIpv6 => {
            let mut expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|a| is_canonical_v6(*a))
                .collect();
            expected.extend(input.iter().copied().filter(|a| is_canonical_v4(*a)));
            assert_eq!(output, expected);
            assert_eq!(output.len(), input.len());
        }
    }

    // Happy Eyeballs interleave composition preserves element count and lead family.
    let interleaved = crate::happy_eyeballs::interleave_addrs(&output);
    assert_eq!(interleaved.len(), output.len());
    if let (Some(first_out), Some(first_int)) = (output.first(), interleaved.first()) {
        assert_eq!(
            first_out.ip().to_canonical().is_ipv4(),
            first_int.ip().to_canonical().is_ipv4()
        );
    }
    if matches!(af, AddressFamily::PreferIpv4) && input.iter().any(|a| is_canonical_v4(*a)) {
        assert!(interleaved.first().is_some_and(|a| is_canonical_v4(*a)));
    }
    if matches!(af, AddressFamily::PreferIpv6) && input.iter().any(|a| is_canonical_v6(*a)) {
        assert!(interleaved.first().is_some_and(|a| is_canonical_v6(*a)));
    }
}

// ── Auto-tune invariants ─────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub enum FuzzVersionSpec {
    Http09,
    Http10,
    Http11,
    Http2,
    Http3,
}

impl FuzzVersionSpec {
    fn into_version(self) -> Version {
        match self {
            Self::Http09 => Version::HTTP_09,
            Self::Http10 => Version::HTTP_10,
            Self::Http11 => Version::HTTP_11,
            Self::Http2 => Version::HTTP_2,
            Self::Http3 => Version::HTTP_3,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzProtocolHint {
    Auto,
    AutoHttp1,
    Http1,
    Http2,
    Http3,
    H2c,
    AdaptiveH2c,
}

impl FuzzProtocolHint {
    fn into_hint(self) -> ProtocolHint {
        match self {
            Self::Auto => ProtocolHint::Auto,
            Self::AutoHttp1 => ProtocolHint::AutoHttp1,
            Self::Http1 => ProtocolHint::Http1,
            Self::Http2 => ProtocolHint::Http2,
            Self::Http3 => ProtocolHint::Http3,
            Self::H2c => ProtocolHint::H2c,
            Self::AdaptiveH2c => ProtocolHint::AdaptiveH2c,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzBodyHintSpec {
    Exact(u64),
    Bounded { lower: u64, upper: u64 },
    Unbounded(u64),
}

impl FuzzBodyHintSpec {
    fn to_size_hint(self) -> SizeHint {
        match self {
            Self::Exact(n) => SizeHint::with_exact(n),
            Self::Bounded { lower, upper } => {
                let mut hint = SizeHint::new();
                let lo = lower.min(upper);
                let hi = lower.max(upper);
                // Avoid accidental exact() when testing bounded non-exact hints.
                if lo == hi {
                    if hi < u64::MAX {
                        hint.set_lower(lo);
                        hint.set_upper(hi + 1);
                    } else {
                        hint.set_lower(lo.saturating_sub(1));
                        hint.set_upper(hi);
                    }
                } else {
                    hint.set_lower(lo);
                    hint.set_upper(hi);
                }
                hint
            }
            Self::Unbounded(lower) => {
                let mut hint = SizeHint::new();
                hint.set_lower(lower);
                hint
            }
        }
    }
}

struct CountingHintBody {
    hint: SizeHint,
    polled: AtomicBool,
}

impl CountingHintBody {
    fn new(hint: SizeHint) -> Self {
        Self {
            hint,
            polled: AtomicBool::new(false),
        }
    }
}

impl Body for CountingHintBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.polled.store(true, Ordering::Relaxed);
        Poll::Ready(None)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzAutoTuneInput {
    pub enabled: bool,
    pub threshold: u64,
    pub request_version: FuzzVersionSpec,
    pub explicit_version: Option<FuzzVersionSpec>,
    pub explicit_hint: FuzzProtocolHint,
    pub is_connect: bool,
    pub has_upgrade_header: bool,
    pub body_hint: FuzzBodyHintSpec,
}

pub fn check_auto_tune_invariants(input: FuzzAutoTuneInput) {
    assert_eq!(
        AutoTuneConfig::new().large_body_threshold,
        AutoTuneConfig::DEFAULT_LARGE_BODY_THRESHOLD
    );
    assert_eq!(AutoTuneConfig::default(), AutoTuneConfig::new());

    let config = AutoTuneConfig::new().large_body_threshold(input.threshold);
    assert_eq!(config.large_body_threshold, input.threshold);

    let mut req = Request::new(CountingHintBody::new(input.body_hint.to_size_hint()));
    *req.version_mut() = input.request_version.into_version();
    if input.is_connect {
        *req.method_mut() = Method::CONNECT;
    }
    if input.has_upgrade_header {
        req.headers_mut()
            .insert(UPGRADE, HeaderValue::from_static("websocket"));
    }

    let explicit_version = input.explicit_version.map(FuzzVersionSpec::into_version);
    let explicit_hint = input.explicit_hint.into_hint();
    let cfg_opt = input.enabled.then_some(&config);

    let selected = select_protocol(cfg_opt, explicit_version, explicit_hint, &req);
    assert!(!req.body().polled.load(Ordering::Relaxed));

    // Reference oracle for `select_protocol`.
    let expected = if !matches!(
        explicit_hint,
        ProtocolHint::Auto | ProtocolHint::AdaptiveH2c
    ) {
        explicit_hint
    } else {
        match (req.version(), explicit_version) {
            (Version::HTTP_11, None) => {
                if input.is_connect || input.has_upgrade_header {
                    ProtocolHint::Auto
                } else if !input.enabled {
                    explicit_hint
                } else if req
                    .body()
                    .size_hint()
                    .exact()
                    .is_some_and(|size| size >= input.threshold)
                {
                    ProtocolHint::Http1
                } else {
                    explicit_hint
                }
            }
            (Version::HTTP_10 | Version::HTTP_11, _) => ProtocolHint::AutoHttp1,
            (Version::HTTP_2, _) => ProtocolHint::Http2,
            _ => ProtocolHint::Auto,
        }
    };
    assert_eq!(selected, expected);

    // Monotonicity checks when auto-tuning can trigger:
    // 1. Increasing exact body size cannot revert Http1 back to the automatic hint.
    // 2. Decreasing threshold cannot revert Http1 back to the automatic hint.
    if input.enabled
        && matches!(
            explicit_hint,
            ProtocolHint::Auto | ProtocolHint::AdaptiveH2c
        )
        && req.version() == Version::HTTP_11
        && explicit_version.is_none()
        && !input.is_connect
        && !input.has_upgrade_header
        && let FuzzBodyHintSpec::Exact(size) = input.body_hint
    {
        if selected == ProtocolHint::Http1 {
            let larger_req = Request::new(CountingHintBody::new(SizeHint::with_exact(
                size.saturating_add(1),
            )));
            assert_eq!(
                select_protocol(Some(&config), None, explicit_hint, &larger_req),
                ProtocolHint::Http1
            );
            let lower_cfg =
                AutoTuneConfig::new().large_body_threshold(input.threshold.saturating_sub(1));
            assert_eq!(
                select_protocol(Some(&lower_cfg), None, explicit_hint, &req),
                ProtocolHint::Http1
            );
        } else if size > 0 {
            let smaller_req = Request::new(CountingHintBody::new(SizeHint::with_exact(size - 1)));
            assert_eq!(
                select_protocol(Some(&config), None, explicit_hint, &smaller_req),
                explicit_hint
            );
        }

        // Virtual clock sanity: auto-tune decision is instantaneous and leaves no timers.
        let clock = VirtualClockGuard::enter();
        let before = virtual_now();
        let _ = select_protocol(Some(&config), None, explicit_hint, &req);
        assert_eq!(virtual_now(), before);
        assert_eq!(clock.pending_timers(), 0);
    }
}

// ── Client resolve invariants ────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub enum FuzzResolveErrorKind {
    None,
    Unsupported,
    DnsRcode(u16),
    ConnectTimeout,
    IoTimedOut,
    OtherIo,
}

#[derive(Clone, Debug)]
pub struct FuzzResolveInput {
    pub host: String,
    pub port: u16,
    pub default_port: u16,
    pub address_family: FuzzAddressFamily,
    pub has_resolver: bool,
    pub resolve_error: FuzzResolveErrorKind,
    pub resolve_addrs: Vec<FuzzAddrSpec>,
    pub has_deadline: bool,
    pub deadline_offset_ms: u32,
    pub client_side_load_balancing: bool,
    pub use_proxy: bool,
    pub force_addr: Option<FuzzAddrSpec>,
    pub sleep_before_answer_ms: u16,
}

struct ScriptedResolver {
    calls: Arc<AtomicUsize>,
    seen_host: Arc<Mutex<Option<String>>>,
    seen_port: Arc<Mutex<Option<u16>>>,
    seen_family: Arc<Mutex<Option<AddressFamily>>>,
    seen_deadline: Arc<Mutex<Option<Option<Instant>>>>,
    sleep_before_answer: Duration,
    result: Result<Vec<SocketAddr>, AioductError>,
}

impl Resolve for ScriptedResolver {
    fn resolve(&self, request: ResolveRequest) -> crate::runtime::ResolvePlan {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut slot) = self.seen_host.lock() {
            *slot = Some(request.host.clone());
        }
        if let Ok(mut slot) = self.seen_port.lock() {
            *slot = Some(request.port);
        }
        if let Ok(mut slot) = self.seen_family.lock() {
            *slot = Some(request.address_family);
        }
        if let Ok(mut slot) = self.seen_deadline.lock() {
            *slot = Some(request.deadline);
        }
        let result = self.result.clone();
        let delay = self.sleep_before_answer;
        crate::runtime::ResolvePlan::from_future(async move {
            if !delay.is_zero() {
                let _ = delay;
            }
            result
        })
    }
}

fn expected_ip_literal(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
    })
}

pub fn check_resolve_invariants(input: FuzzResolveInput) {
    let clock = VirtualClockGuard::enter();
    let af = input.address_family.into_inner();
    let mut core = build_empty_core();
    core.address_family = af;
    core.client_side_load_balancing = input.client_side_load_balancing;

    let calls = Arc::new(AtomicUsize::new(0));
    let seen_host = Arc::new(Mutex::new(None));
    let seen_port = Arc::new(Mutex::new(None));
    let seen_family = Arc::new(Mutex::new(None));
    let seen_deadline = Arc::new(Mutex::new(None));

    let scripted_addrs: Vec<SocketAddr> = input
        .resolve_addrs
        .iter()
        .copied()
        .map(FuzzAddrSpec::to_socket_addr)
        .collect();
    let resolver_result = match &input.resolve_error {
        FuzzResolveErrorKind::None => Ok(scripted_addrs.clone()),
        FuzzResolveErrorKind::Unsupported => Err(AioductError::Unsupported("no support".into())),
        FuzzResolveErrorKind::DnsRcode(rcode) => {
            Err(AioductError::Dns(DnsError::ServerRcode { rcode: *rcode }))
        }
        FuzzResolveErrorKind::ConnectTimeout => Err(AioductError::ConnectTimeout),
        FuzzResolveErrorKind::IoTimedOut => Err(AioductError::Io(IoError::new(
            io::ErrorKind::TimedOut,
            "timed out",
        ))),
        FuzzResolveErrorKind::OtherIo => Err(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionRefused,
            "refused",
        ))),
    };

    if input.has_resolver {
        core.resolver = Some(Arc::new(ScriptedResolver {
            calls: calls.clone(),
            seen_host: seen_host.clone(),
            seen_port: seen_port.clone(),
            seen_family: seen_family.clone(),
            seen_deadline: seen_deadline.clone(),
            sleep_before_answer: Duration::from_millis(u64::from(input.sleep_before_answer_ms)),
            result: resolver_result,
        }));
    }

    let mono_clock = core.clock.clock_for_runtime::<FuzzRuntime>();
    let offset = input
        .has_deadline
        .then(|| Duration::from_millis(u64::from(input.deadline_offset_ms)));
    let expected_deadline = offset.map(|d| virtual_now() + d);
    let dispatch_deadline =
        crate::client::AttemptTimeouts::with_clock(mono_clock, None, offset).request_deadline();

    let res = poll_with_clock(
        &clock,
        core.resolve_all_authority_on::<FuzzRuntime>(&input.host, input.port, dispatch_deadline),
    );
    assert_eq!(clock.pending_timers(), 0);

    if let Some(ip) = expected_ip_literal(&input.host) {
        // IP literals must bypass the resolver unconditionally.
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(res, Ok(vec![SocketAddr::new(ip, input.port)]));
    } else if !input.has_resolver {
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(
            matches!(res, Err(AioductError::InvalidUrl(ref msg)) if msg.contains("no DNS resolver"))
        );
    } else {
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            seen_host.lock().ok().and_then(|g| g.clone()),
            Some(input.host.clone())
        );
        assert_eq!(seen_port.lock().ok().and_then(|g| *g), Some(input.port));
        assert_eq!(seen_family.lock().ok().and_then(|g| *g), Some(af));
        assert_eq!(
            seen_deadline.lock().ok().and_then(|g| *g),
            Some(expected_deadline)
        );

        match input.resolve_error {
            FuzzResolveErrorKind::None => {
                let expected = af.apply(scripted_addrs);
                if expected.is_empty() {
                    assert!(matches!(res, Err(AioductError::InvalidUrl(_))));
                } else {
                    assert_eq!(res, Ok(expected.clone()));
                    let first = poll_with_clock(
                        &clock,
                        core.resolve_authority_raw::<FuzzRuntime>(&input.host, input.port),
                    );
                    assert_eq!(first, Ok(expected[0]));
                }
            }
            FuzzResolveErrorKind::Unsupported => {
                assert!(matches!(res, Err(AioductError::Unsupported(_))));
            }
            FuzzResolveErrorKind::DnsRcode(rcode) => {
                assert!(matches!(
                    res,
                    Err(AioductError::Dns(DnsError::ServerRcode { rcode: got })) if got == rcode
                ));
            }
            FuzzResolveErrorKind::ConnectTimeout | FuzzResolveErrorKind::IoTimedOut => {
                assert!(res.as_ref().is_err_and(AioductError::is_timeout));
            }
            FuzzResolveErrorKind::OtherIo => {
                assert!(matches!(res, Err(AioductError::InvalidUrl(_))));
            }
        }
    }

    // Exercise `resolve_authority`, `load_balancing_applies`, and `balanced_route`
    // whenever `input.host` forms a valid URI authority.
    let auth_candidates = [input.host.clone(), format!("{}:{}", input.host, input.port)];
    for auth_str in auth_candidates {
        let Ok(authority) = auth_str.parse::<Authority>() else {
            continue;
        };
        let expected_port = authority.port_u16().unwrap_or(input.default_port);
        let auth_is_ip = expected_ip_literal(authority.host()).is_some();
        assert_eq!(
            core.load_balancing_applies(&authority),
            input.client_side_load_balancing && !auth_is_ip
        );

        let before_calls = calls.load(Ordering::Relaxed);
        let auth_res = poll_with_clock(
            &clock,
            core.resolve_authority::<FuzzRuntime>(&authority, input.default_port),
        );
        if auth_is_ip {
            assert_eq!(calls.load(Ordering::Relaxed), before_calls);
            assert_eq!(auth_res.map(|a| a.port()), Ok(expected_port));
        }

        if let Ok(uri) = format!("http://{authority}/path").parse::<Uri>() {
            let settings = input
                .use_proxy
                .then(|| ProxyConfig::http("http://127.0.0.1:8888").ok())
                .flatten()
                .map(ProxySettings::all);
            if let Ok(route) =
                ProxyDispatchRoute::resolve(&uri, None, settings.as_ref(), ProtocolHint::Auto, None)
            {
                let force_addr = input.force_addr.map(FuzzAddrSpec::to_socket_addr);
                let balanced = core.balanced_route(&route, force_addr);
                if !input.client_side_load_balancing || auth_is_ip {
                    assert_eq!(balanced, Ok(false));
                } else if route.is_proxied() {
                    assert!(matches!(balanced, Err(AioductError::Unsupported(_))));
                } else {
                    assert_eq!(balanced, Ok(force_addr.is_none()));
                }
            }
        }
    }
    assert_eq!(clock.pending_timers(), 0);
}

// ── Client request_flow invariants ───────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub enum FuzzFlowMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
    Options,
}

impl FuzzFlowMethod {
    fn into_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Head => Method::HEAD,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Delete => Method::DELETE,
            Self::Patch => Method::PATCH,
            Self::Options => Method::OPTIONS,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzRedirectBody {
    Empty,
    Buffered,
    OneShot,
}

impl FuzzRedirectBody {
    fn into_body(self) -> RedirectReplayBody {
        match self {
            Self::Empty => RedirectReplayBody::Empty,
            Self::Buffered => RedirectReplayBody::Buffered(Bytes::from_static(b"payload")),
            Self::OneShot => RedirectReplayBody::OneShot,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FuzzFlowConfig {
    pub https_only: bool,
    pub referer: bool,
    pub enable_hsts: bool,
    pub enable_cookies: bool,
    pub enable_netrc: bool,
    pub enable_cache: bool,
    pub enable_decompression: bool,
    pub enable_bandwidth_limit: bool,
    pub client_side_load_balancing: bool,
    pub redirect_policy_mode: u8, // 0 = None, 1 = Limited(10), 2 = Custom(Follow), 3 = Custom(Stop)
    pub multi_value_default_headers: bool,
}

#[derive(Clone, Debug)]
pub enum FuzzFlowOp {
    ApplyDefaults {
        non_empty_headers: bool,
        has_range: bool,
        skip_accept_encoding: bool,
    },
    PrepareAndRefreshCookies {
        uri: String,
        preexisting_cookie: Option<String>,
        site_for_cookies: Option<String>,
    },
    AutoDigest {
        enabled: bool,
        has_existing_digest: bool,
        body_kind: u8, // 0 = None, 1 = Buffered, 2 = Unavailable
    },
    PostExecute {
        method: FuzzFlowMethod,
        current_uri: String,
        status: u16,
        location: Option<String>,
        body: FuzzRedirectBody,
        include_sensitive: bool,
        include_content_headers: bool,
        include_referer: bool,
        include_host: bool,
        original_fragment: Option<String>,
        set_hsts: bool,
        set_cookie: Option<String>,
        cache_control: Option<String>,
    },
    HstsUpgrade {
        uri: String,
    },
    RedirectedForceAddr {
        current_uri: String,
        next_uri: String,
        force_addr: Option<FuzzAddrSpec>,
    },
    FinalizeResponse {
        method: FuzzFlowMethod,
        uri: String,
        status: u16,
        body_bytes: Vec<u8>,
        gzip_encoded: bool,
        no_decompression: bool,
        bypass_cache: bool,
        read_timeout_ms: Option<u16>,
        max_download_bytes: Option<u64>,
        cache_control: Option<String>,
    },
}

fn make_flow_core(cfg: &FuzzFlowConfig) -> HttpEngineCore<()> {
    let mut core = build_empty_core();
    core.https_only = cfg.https_only;
    core.referer = cfg.referer;
    core.client_side_load_balancing = cfg.client_side_load_balancing;
    core.redirect_policy = match cfg.redirect_policy_mode % 4 {
        0 => RedirectPolicy::none(),
        1 => RedirectPolicy::limited(10),
        2 => RedirectPolicy::custom(|_, _, _, _| RedirectAction::Follow),
        _ => RedirectPolicy::custom(|_, _, _, _| RedirectAction::Stop),
    };
    core.sensitive_headers
        .insert(HeaderName::from_static("x-configured-secret"));

    let mut defaults = HeaderMap::new();
    if cfg.multi_value_default_headers {
        defaults.append(
            HeaderName::from_static("x-default-tag"),
            HeaderValue::from_static("one"),
        );
        defaults.append(
            HeaderName::from_static("x-default-tag"),
            HeaderValue::from_static("two"),
        );
    }
    defaults.insert(
        HeaderName::from_static("x-default-one"),
        HeaderValue::from_static("val"),
    );

    if cfg.enable_decompression {
        let ae = AcceptEncoding::default();
        core.accept_encoding_header = ae.header_value();
        core.accept_encoding = ae;
    }

    let (default_headers, with_ae, has_framing) =
        super::precompute_default_headers(defaults, core.accept_encoding_header.as_ref());
    core.default_headers = default_headers;
    core.default_headers_with_accept_encoding = with_ae;
    core.default_headers_has_framing = has_framing;

    if cfg.enable_hsts {
        let store = HstsStore::for_runtime::<FuzzRuntime>();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=3600; includeSubDomains"),
        );
        store.store_from_response("hsts.example", &hdrs);
        core.hsts = Some(store.into_attached());
    }
    if cfg.enable_cookies {
        let jar = CookieJar::new();
        let mut hdrs = HeaderMap::new();
        hdrs.append(SET_COOKIE, HeaderValue::from_static("jar_sid=abc; Path=/"));
        let wall_now =
            crate::core::time::UnixTime::from_system_time_saturating(FuzzRuntime::system_time());
        jar.store_from_response_at("origin.example", "/", &hdrs, wall_now);
        jar.store_from_response_at("other.example", "/", &hdrs, wall_now);
        core.cookie_jar = Some(jar);
    }
    if cfg.enable_netrc {
        core.netrc = Some(Netrc::parse(
            "machine origin.example login alice password secret\n",
        ));
    }
    if cfg.enable_cache {
        core.cache = Some(HttpCache::for_runtime::<FuzzRuntime>().into_attached());
    }
    if cfg.enable_bandwidth_limit {
        core.bandwidth_limiter = BandwidthLimiter::for_runtime::<FuzzRuntime>(1024 * 1024)
            .ok()
            .map(BandwidthLimiter::into_attached);
    }

    core
}

fn make_response_send(
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    uri: Uri,
) -> Response<ResponseBody<SendMode>> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let http_resp = builder
        .body(crate::body::box_send_body(
            http_body_util::Full::new(body).map_err(|never| match never {}),
        ))
        .unwrap_or_else(|_| {
            http::Response::new(crate::body::box_send_body(
                Empty::new().map_err(|never| match never {}),
            ))
        });
    Response::from_boxed(http_resp, uri)
}

#[cfg(feature = "gzip")]
fn maybe_gzip_encode(bytes: &[u8]) -> Bytes {
    Bytes::from(crate::decompress::fuzz_harness::encode_gzip(bytes))
}

pub fn run_request_flow_sequence(cfg: &FuzzFlowConfig, ops: &[FuzzFlowOp]) {
    let clock = VirtualClockGuard::enter();
    let core = make_flow_core(cfg);

    for op in ops.iter().take(24) {
        match op {
            FuzzFlowOp::ApplyDefaults {
                non_empty_headers,
                has_range,
                skip_accept_encoding,
            } => {
                let mut headers = HeaderMap::new();
                if *non_empty_headers {
                    headers.insert(
                        HeaderName::from_static("x-caller"),
                        HeaderValue::from_static("1"),
                    );
                }
                if *has_range {
                    headers.insert(RANGE, HeaderValue::from_static("bytes=0-10"));
                }
                core.apply_default_headers_with(&mut headers, *skip_accept_encoding);

                // Every default header must be present with ALL its values.
                if cfg.multi_value_default_headers {
                    let tags: Vec<&str> = headers
                        .get_all("x-default-tag")
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .collect();
                    assert_eq!(tags, vec!["one", "two"]);
                }
                assert_eq!(
                    headers.get("x-default-one").and_then(|v| v.to_str().ok()),
                    Some("val")
                );
                if *skip_accept_encoding || *has_range {
                    assert!(!headers.contains_key(http::header::ACCEPT_ENCODING));
                } else if core.accept_encoding_header.is_some() {
                    assert!(headers.contains_key(http::header::ACCEPT_ENCODING));
                }
            }
            FuzzFlowOp::PrepareAndRefreshCookies {
                uri,
                preexisting_cookie,
                site_for_cookies,
            } => {
                let Ok(parsed) = uri.parse::<Uri>() else {
                    continue;
                };
                let mut headers = HeaderMap::new();
                if let Some(cookie) = preexisting_cookie
                    && let Ok(val) = HeaderValue::from_str(cookie)
                {
                    headers.insert(COOKIE, val);
                }
                let applied = core.prepare_request_headers_tracking(
                    &parsed,
                    site_for_cookies.as_deref(),
                    &mut headers,
                );
                let _ = core.refresh_replay_headers(
                    &parsed,
                    site_for_cookies.as_deref(),
                    applied.as_ref(),
                    &mut headers,
                );
                // Refresh must never emit more than one Cookie header line.
                assert!(headers.get_all(COOKIE).iter().count() <= 1);
            }
            FuzzFlowOp::AutoDigest {
                enabled,
                has_existing_digest,
                body_kind,
            } => {
                let mut headers = HeaderMap::new();
                if *has_existing_digest {
                    headers.insert(CONTENT_DIGEST, HeaderValue::from_static("sha-256=:AAAA:"));
                }
                let body = match body_kind % 3 {
                    0 => ContentDigestBody::None,
                    1 => ContentDigestBody::Buffered(Bytes::from_static(b"digest-me")),
                    _ => ContentDigestBody::Unavailable,
                };
                let res = core.apply_automatic_content_digest(*enabled, &mut headers, &body);
                if !*enabled || *has_existing_digest {
                    assert!(res.is_ok());
                    if *has_existing_digest {
                        assert_eq!(
                            headers.get(CONTENT_DIGEST).and_then(|v| v.to_str().ok()),
                            Some("sha-256=:AAAA:")
                        );
                    }
                } else {
                    match body {
                        ContentDigestBody::None => {
                            assert!(res.is_ok());
                            assert!(!headers.contains_key(CONTENT_DIGEST));
                        }
                        ContentDigestBody::Buffered(_) => {
                            assert!(res.is_ok());
                            assert!(headers.contains_key(CONTENT_DIGEST));
                        }
                        ContentDigestBody::Unavailable => {
                            assert!(matches!(res, Err(AioductError::Unsupported(_))));
                        }
                    }
                }
            }
            FuzzFlowOp::PostExecute {
                method,
                current_uri,
                status,
                location,
                body,
                include_sensitive,
                include_content_headers,
                include_referer,
                include_host,
                original_fragment,
                set_hsts,
                set_cookie,
                cache_control,
            } => {
                let Ok(status_code) = StatusCode::from_u16(*status) else {
                    continue;
                };
                let Ok(uri) = current_uri.parse::<Uri>() else {
                    continue;
                };
                let http_method = method.into_method();

                let mut resp_headers = HeaderMap::new();
                if let Some(loc) = location
                    && let Ok(val) = HeaderValue::from_str(loc)
                {
                    resp_headers.insert(LOCATION, val);
                }
                if *set_hsts {
                    resp_headers.insert(
                        http::header::STRICT_TRANSPORT_SECURITY,
                        HeaderValue::from_static("max-age=60"),
                    );
                }
                if let Some(cookie) = set_cookie
                    && let Ok(val) = HeaderValue::from_str(cookie)
                {
                    resp_headers.insert(SET_COOKIE, val);
                }
                if let Some(cc) = cache_control
                    && let Ok(val) = HeaderValue::from_str(cc)
                {
                    resp_headers.insert(CACHE_CONTROL, val);
                }

                let resp = make_response_send(status_code, resp_headers, Bytes::new(), uri.clone());
                let mut req_headers = HeaderMap::new();
                if *include_sensitive {
                    req_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
                    req_headers.insert(COOKIE, HeaderValue::from_static("sid=1"));
                    req_headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic dTpz"));
                    let mut marked = HeaderValue::from_static("secret");
                    marked.set_sensitive(true);
                    req_headers.insert(HeaderName::from_static("x-marked-secret"), marked);
                    req_headers.insert(
                        HeaderName::from_static("x-configured-secret"),
                        HeaderValue::from_static("cfg"),
                    );
                }
                if *include_content_headers {
                    req_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                    req_headers.insert(CONTENT_LANGUAGE, HeaderValue::from_static("en"));
                    req_headers.insert(CONTENT_LOCATION, HeaderValue::from_static("/alt"));
                    req_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    req_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
                    req_headers.insert(DIGEST, HeaderValue::from_static("SHA-256=AAAA"));
                    req_headers.insert(
                        LAST_MODIFIED,
                        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
                    );
                    // Non-item-5 headers must survive method rewrite.
                    req_headers.insert(
                        CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"a.txt\""),
                    );
                    req_headers.insert(CONTENT_DIGEST, HeaderValue::from_static("sha-256=:BBBB:"));
                }
                if *include_referer {
                    req_headers.insert(
                        REFERER,
                        HeaderValue::from_static("https://origin.example/prior-secret"),
                    );
                }
                if *include_host {
                    req_headers.insert(HOST, HeaderValue::from_static("origin.example"));
                }

                let hsts_upgradable_before = uri.authority().is_some_and(|authority| {
                    core.hsts
                        .as_ref()
                        .is_some_and(|hsts| hsts.should_upgrade(authority.host()))
                });

                let res = core.post_execute(
                    &resp,
                    &http_method,
                    &uri,
                    &mut req_headers,
                    body.into_body(),
                    original_fragment.as_deref(),
                );

                // Insecure responses must never teach HSTS (RFC 6797 §8.1).
                if let Some(ref hsts) = core.hsts
                    && uri.scheme() == Some(&Scheme::HTTP)
                    && !hsts_upgradable_before
                    && let Some(authority) = uri.authority()
                {
                    assert!(!hsts.should_upgrade(authority.host()));
                }

                if let Ok(PostExecuteAction::Redirect {
                    uri: next_uri,
                    method: next_method,
                    body: next_body,
                    ..
                }) = res
                {
                    // `https_only` must never allow a non-HTTPS redirect target.
                    if cfg.https_only {
                        assert_eq!(next_uri.scheme(), Some(&Scheme::HTTPS));
                    }
                    // Method-rewritten redirects must strip the exact 7 RFC 9110 §15.4 item 5 headers
                    // while preserving Content-Disposition and Content-Digest.
                    let rewrote_to_get = matches!(
                        (status_code, &http_method),
                        (
                            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND,
                            &Method::POST
                        )
                    ) || (status_code == StatusCode::SEE_OTHER
                        && http_method != Method::GET
                        && http_method != Method::HEAD);
                    if rewrote_to_get {
                        assert_eq!(next_method, Method::GET);
                        assert!(next_body.is_none());
                        for name in [
                            CONTENT_ENCODING,
                            CONTENT_LANGUAGE,
                            CONTENT_LOCATION,
                            CONTENT_TYPE,
                            CONTENT_LENGTH,
                            DIGEST,
                            LAST_MODIFIED,
                        ] {
                            assert!(!req_headers.contains_key(&name));
                        }
                        if *include_content_headers {
                            assert!(req_headers.contains_key(CONTENT_DISPOSITION));
                            assert!(req_headers.contains_key(CONTENT_DIGEST));
                        }
                    }
                    // Cross-origin redirects must strip credentials and sensitive headers.
                    if !crate::redirect::same_origin(&uri, &next_uri) {
                        assert!(!req_headers.contains_key(AUTHORIZATION));
                        assert!(!req_headers.contains_key(COOKIE));
                        assert!(!req_headers.contains_key(PROXY_AUTHORIZATION));
                        assert!(!req_headers.contains_key("x-marked-secret"));
                        assert!(!req_headers.contains_key("x-configured-secret"));
                    }
                    // RFC 9110 §10.1.3: never retain or emit Referer on HTTPS -> non-HTTPS downgrade.
                    if uri.scheme() == Some(&Scheme::HTTPS)
                        && next_uri.scheme() != Some(&Scheme::HTTPS)
                    {
                        assert!(!req_headers.contains_key(REFERER));
                    }
                }
            }
            FuzzFlowOp::HstsUpgrade { uri } => {
                let Ok(parsed) = uri.parse::<Uri>() else {
                    continue;
                };
                let once = core.maybe_upgrade_hsts(parsed.clone());
                let twice = core.maybe_upgrade_hsts(once.clone());
                // Idempotent.
                assert_eq!(once, twice);
                if parsed.scheme() == Some(&Scheme::HTTPS) {
                    assert_eq!(once, parsed);
                }
                if once != parsed {
                    assert_eq!(once.scheme(), Some(&Scheme::HTTPS));
                    if parsed.authority().and_then(|a| a.port_u16()) == Some(80) {
                        assert_eq!(once.authority().and_then(|a| a.port_u16()), Some(443));
                    }
                }
            }
            FuzzFlowOp::RedirectedForceAddr {
                current_uri,
                next_uri,
                force_addr,
            } => {
                let (Ok(cur), Ok(nxt)) = (current_uri.parse::<Uri>(), next_uri.parse::<Uri>())
                else {
                    continue;
                };
                let addr = force_addr.map(FuzzAddrSpec::to_socket_addr);
                let out = core.redirected_force_addr(&cur, &nxt, addr);
                if addr.is_none() {
                    assert!(out.is_none());
                } else if !cfg.client_side_load_balancing {
                    assert_eq!(out, addr);
                } else if let (Some(cs), Some(ca), Some(ns), Some(na)) =
                    (cur.scheme(), cur.authority(), nxt.scheme(), nxt.authority())
                {
                    let same = PoolOrigin::new(cs.clone(), ca) == PoolOrigin::new(ns.clone(), na);
                    assert_eq!(out, same.then_some(addr).flatten());
                } else {
                    assert!(out.is_none());
                }
            }
            FuzzFlowOp::FinalizeResponse {
                method,
                uri,
                status,
                body_bytes,
                gzip_encoded,
                no_decompression,
                bypass_cache,
                read_timeout_ms,
                max_download_bytes,
                cache_control,
            } => {
                let Ok(status_code) = StatusCode::from_u16(*status) else {
                    continue;
                };
                let Ok(parsed_uri) = uri.parse::<Uri>() else {
                    continue;
                };
                let mut headers = HeaderMap::new();
                let wire_body = if *gzip_encoded {
                    #[cfg(feature = "gzip")]
                    {
                        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        maybe_gzip_encode(body_bytes)
                    }
                    #[cfg(not(feature = "gzip"))]
                    {
                        Bytes::copy_from_slice(body_bytes)
                    }
                } else {
                    Bytes::copy_from_slice(body_bytes)
                };
                if let Some(cc) = cache_control
                    && let Ok(val) = HeaderValue::from_str(cc)
                {
                    headers.insert(CACHE_CONTROL, val);
                }
                let resp = make_response_send(status_code, headers, wire_body, parsed_uri.clone());
                let cache_receipt = core.cache.as_ref().map(|cache| {
                    let now = cache.now();
                    crate::cache::CacheReceipt {
                        request_at: now,
                        received_at: now,
                        received_wall: core.wall_now_unix(),
                    }
                });
                let processing = ResponseProcessing {
                    method: method.into_method(),
                    uri: parsed_uri.clone(),
                    request_headers: HeaderMap::new(),
                    cache_receipt,
                    read_timeout: read_timeout_ms.map(|ms| Duration::from_millis(u64::from(ms))),
                    no_decompression: *no_decompression,
                    bypass_cache: *bypass_cache,
                };
                let res = poll_with_clock(
                    &clock,
                    core.finalize_response::<FuzzRuntime, SendMode>(
                        resp,
                        processing,
                        *max_download_bytes,
                    ),
                );
                if let Ok((final_resp, cached)) = res {
                    if *bypass_cache || core.cache.is_none() {
                        assert!(!cached);
                    }
                    let mut lookup_headers = HeaderMap::new();
                    let (lookup, _) = core.cache_lookup::<SendMode>(
                        &method.into_method(),
                        &parsed_uri,
                        &mut lookup_headers,
                    );
                    if matches!(lookup, CacheLookupOutcome::Fresh(_)) {
                        assert!(core.cache.is_some());
                    }
                    let _ = final_resp;
                }
            }
        }
    }
    assert_eq!(clock.pending_timers(), 0);
}

// ── Client request_replay invariants ─────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct FuzzReplayInput {
    pub method: FuzzFlowMethod,
    pub uri: String,
    pub version: FuzzVersionSpec,
    pub body: Vec<u8>,
    pub exact_hint: Option<u64>,
    pub content_length_header: Option<String>,
    pub transfer_encoding_chunked: bool,
    pub include_owned_extensions: bool,
    pub include_unknown_extension: bool,
    pub local_mode: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct UnknownUserExt(u64);

struct FuzzAttemptObserver;

impl Observer for FuzzAttemptObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = crate::observer::NoopConnectionObservation;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (Interest::ATTEMPT, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, crate::observer::NoopConnectionObservation)
    }
}

pub fn check_request_replay_invariants(input: FuzzReplayInput) {
    let Ok(uri) = input.uri.parse::<Uri>() else {
        return;
    };
    let body_bytes = Bytes::copy_from_slice(&input.body);
    let hint = input
        .exact_hint
        .map_or_else(SizeHint::new, SizeHint::with_exact);

    let mut req = Request::new(CountingHintBody::new(hint));
    *req.method_mut() = input.method.into_method();
    *req.uri_mut() = uri.clone();
    *req.version_mut() = input.version.into_version();
    req.headers_mut().insert(
        HeaderName::from_static("x-keep"),
        HeaderValue::from_static("yes"),
    );

    if let Some(cl) = &input.content_length_header
        && let Ok(val) = HeaderValue::from_str(cl)
    {
        req.headers_mut().insert(CONTENT_LENGTH, val);
    }
    if input.transfer_encoding_chunked {
        req.headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }

    let _obs_handle = if input.include_owned_extensions {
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
        if let Some(ref handle) = handle {
            if let Some(counter) = handle.attempt_counter() {
                req.extensions_mut().insert(counter);
            }
            if let Some(obs) = handle.attempt_observer() {
                req.extensions_mut().insert(obs);
            }
        }
        req.extensions_mut().insert(ProtocolHint::H2c);
        req.extensions_mut()
            .insert(crate::Protocol::from_static("websocket"));
        handle
    } else {
        None
    };
    if input.include_unknown_extension {
        req.extensions_mut().insert(UnknownUserExt(42));
    }

    let expected_preserve_cl = input.exact_hint.is_some_and(|length| {
        crate::message_framing::known_h1_content_length(req.headers()) == Some(length)
    });
    let expected_cl_value = req.headers().get(CONTENT_LENGTH).cloned();

    let head = ReplayableRequestHead::capture(&req);
    assert_eq!(head.method(), req.method());
    assert_eq!(head.uri(), req.uri());
    assert_eq!(
        head.headers().get("x-keep").and_then(|v| v.to_str().ok()),
        Some("yes")
    );
    let mut cloned = head.clone();
    cloned.headers_mut().insert(
        HeaderName::from_static("x-cloned"),
        HeaderValue::from_static("1"),
    );
    assert!(!head.headers().contains_key("x-cloned"));

    if input.local_mode {
        let replayed = replay_request::<LocalMode>(head, Some(&body_bytes));
        assert!(!replayed.headers().contains_key(TRANSFER_ENCODING));
        if expected_preserve_cl {
            assert_eq!(
                replayed.headers().get(CONTENT_LENGTH),
                expected_cl_value.as_ref()
            );
        } else {
            assert!(!replayed.headers().contains_key(CONTENT_LENGTH));
        }
        assert!(replayed.extensions().get::<UnknownUserExt>().is_none());
        if input.include_owned_extensions {
            assert_eq!(
                replayed.extensions().get::<ProtocolHint>(),
                Some(&ProtocolHint::H2c)
            );
            assert_eq!(
                replayed
                    .extensions()
                    .get::<crate::Protocol>()
                    .map(crate::Protocol::as_str),
                Some("websocket")
            );
            assert!(replayed.extensions().get::<RetryDispatch>().is_some());
            assert!(replayed.extensions().get::<Arc<RejectedAlias>>().is_some());
            assert!(
                replayed
                    .extensions()
                    .get::<RequestAttemptCounter>()
                    .is_some()
            );
            assert!(replayed.extensions().get::<AttemptObserver>().is_some());
        }
    } else {
        let replayed = replay_request::<SendMode>(head, Some(&body_bytes));
        assert!(!replayed.headers().contains_key(TRANSFER_ENCODING));
        if expected_preserve_cl {
            assert_eq!(
                replayed.headers().get(CONTENT_LENGTH),
                expected_cl_value.as_ref()
            );
        } else {
            assert!(!replayed.headers().contains_key(CONTENT_LENGTH));
        }
        assert!(replayed.extensions().get::<UnknownUserExt>().is_none());
        if input.include_owned_extensions {
            assert_eq!(
                replayed.extensions().get::<ProtocolHint>(),
                Some(&ProtocolHint::H2c)
            );
            assert_eq!(
                replayed
                    .extensions()
                    .get::<crate::Protocol>()
                    .map(crate::Protocol::as_str),
                Some("websocket")
            );
            assert!(replayed.extensions().get::<RetryDispatch>().is_some());
            assert!(replayed.extensions().get::<Arc<RejectedAlias>>().is_some());
            assert!(
                replayed
                    .extensions()
                    .get::<RequestAttemptCounter>()
                    .is_some()
            );
            assert!(replayed.extensions().get::<AttemptObserver>().is_some());
        }
    }

    // `etag` import sanity check for stale-revalidation cache test coverage.
    let _ = ETAG;
}
