use std::any::Any;
use std::cell::RefCell;
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use http::uri::{Authority, Scheme};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty, Full};

use super::super::connection_lifecycle::PooledSendError;
use super::super::dispatch_machine::{
    DirectConnectAction, DirectConnectComplete, DirectConnectEvent, DirectConnectMachine,
    DirectDialTarget, DirectOriginProtocol, DispatchMode, DispatchRouteInput, DispatchRoutePlan,
    FreshSendDecision, PooledSendContext, PooledSendDecision, ProxyPlan, capture_fresh_replay_head,
    classify_fresh_send_result, classify_pooled_send_result, configure_tcp_socket,
    finalize_direct_connection, observe_connection_acquired, observe_pool_lookup_result,
    observe_pool_lookup_start,
};
use super::super::h2_peer_settings::H2PeerSettingsRequirement;
use super::super::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::super::request_replay::ReplayableRequestHead;
use super::super::{AttemptTimeouts, BodyReplayability, HttpEngineCore};
use crate::address_family::AddressFamily;
use crate::body::BoxBodySend;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeAction, H2cProbeCache, H2cProbeKey};
use crate::observer::{
    AttemptDispatchObserver, ConnectionAcquisitionPhase, ConnectionAcquisitionResource,
    ConnectionAssociation, PhaseSkipReason, PoolLookupResult, RetryReason,
};
use crate::pool::{
    ConnectionPool, H2Body, PoolKey, PooledConnection, ProtocolHint, ProxyRoute, RejectedAlias,
};
use crate::proxy::{ProxyChain, ProxyConfig};
use crate::redirect::RedirectPolicy;
use crate::response::Response;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{RuntimeCompletion, SocketConfig};
use crate::timeout::FirstByte;
use crate::tls::TlsInfo;

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn empty_core_for<B: 'static>() -> HttpEngineCore<B> {
    HttpEngineCore {
        pool: ConnectionPool::new(),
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
        h2c_probe_cache: H2cProbeCache::new(),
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

fn empty_core() -> HttpEngineCore<()> {
    empty_core_for::<()>()
}

struct NullIo;

impl hyper::rt::Read for NullIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl hyper::rt::Write for NullIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy)]
struct NoopExecutor;

impl<F> hyper::rt::Executor<F> for NoopExecutor
where
    F: Future + 'static,
{
    fn execute(&self, _fut: F) {}
}

struct SyncTestRuntime;

impl RuntimeCompletion for SyncTestRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <crate::runtime::resolve_plan::TestRuntime as RuntimeCompletion>::Sleep;

    fn now() -> std::time::Instant {
        crate::runtime::resolve_plan::TestRuntime::now()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep(duration)
    }

    fn sleep_until(deadline: std::time::Instant) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep_until(deadline)
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        unreachable!("synchronous unit tests poll futures directly")
    }
}

fn empty_send_body() -> BoxBodySend {
    crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}))
}

fn make_send_request(method: Method, uri: &str) -> Request<BoxBodySend> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(empty_send_body())
        .unwrap()
}

fn make_test_response(status: StatusCode) -> Response {
    let body = crate::body::box_send_body(Full::new(Bytes::new()).map_err(|never| match never {}));
    let raw = http::Response::builder().status(status).body(body).unwrap();
    Response::from_boxed(raw, Uri::from_static("https://example.com/resource"))
}

fn sync_h1_conn() -> (PooledConnection<BoxBodySend>, Box<dyn Any>) {
    let (sender, driver) = hyper::client::conn::http1::handshake::<_, BoxBodySend>(NullIo)
        .now_or_never()
        .expect("http1 handshake resolves immediately")
        .expect("http1 handshake succeeds");
    (PooledConnection::new_h1(sender), Box::new(driver))
}

fn sync_h2_conn() -> (
    PooledConnection<BoxBodySend>,
    crate::runtime::task_group::H2DriverGuard,
    Box<dyn Any>,
) {
    let (sender, driver) =
        hyper::client::conn::http2::handshake::<_, _, H2Body<BoxBodySend>>(NoopExecutor, NullIo)
            .now_or_never()
            .expect("http2 handshake resolves immediately")
            .expect("http2 handshake succeeds");
    let group = TaskGroup::default();
    let exit = group.register_h2_driver();
    let mut conn = PooledConnection::new_h2(sender);
    conn.task_group = Some(group);
    (conn, exit, Box::new(driver))
}

fn expired_first_byte() -> FirstByte {
    let clock = FirstByte::new(Duration::ZERO);
    let req = make_send_request(Method::GET, "https://example.com/resource");
    let _prepared = clock.prepare(req, crate::body::box_send_body);
    clock
}

fn test_pool_key(uri: &str, hint: ProtocolHint) -> PoolKey {
    let uri: Uri = uri.parse().unwrap();
    PoolKey::with_hint(
        uri.scheme().unwrap().clone(),
        uri.authority().unwrap().clone(),
        hint,
    )
}

fn make_closed_h2_error(conn: &mut PooledConnection<BoxBodySend>) -> AioductError {
    let req = make_send_request(Method::GET, "https://example.com/resource").map(H2Body::untracked);
    match &mut conn.conn {
        crate::pool::HttpConnection::H2(sender) => sender
            .send_request(req)
            .now_or_never()
            .expect("closed H2 sender fails immediately")
            .err()
            .map(AioductError::from)
            .expect("closed H2 sender must return error"),
        _ => panic!("expected H2 connection"),
    }
}

type KeepaliveCall = (Duration, Option<Duration>, Option<u32>);

struct MockSocketConfig {
    keepalive_calls: RefCell<Vec<KeepaliveCall>>,
    fast_open_calls: RefCell<usize>,
    fail_keepalive: bool,
    fail_fast_open: bool,
    #[cfg(target_os = "linux")]
    bind_device_calls: RefCell<Vec<String>>,
    #[cfg(target_os = "linux")]
    fail_bind_device: bool,
}

impl Default for MockSocketConfig {
    fn default() -> Self {
        Self {
            keepalive_calls: RefCell::new(Vec::new()),
            fast_open_calls: RefCell::new(0),
            fail_keepalive: false,
            fail_fast_open: false,
            #[cfg(target_os = "linux")]
            bind_device_calls: RefCell::new(Vec::new()),
            #[cfg(target_os = "linux")]
            fail_bind_device: false,
        }
    }
}

impl SocketConfig for MockSocketConfig {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.keepalive_calls
            .borrow_mut()
            .push((time, interval, retries));
        if self.fail_keepalive {
            return Err(io::Error::other("keepalive failed"));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn bind_device(&self, interface: &str) -> io::Result<()> {
        self.bind_device_calls
            .borrow_mut()
            .push(interface.to_owned());
        if self.fail_bind_device {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "bind_device failed",
            ));
        }
        Ok(())
    }

    fn set_fast_open(&self) -> io::Result<()> {
        *self.fast_open_calls.borrow_mut() += 1;
        if self.fail_fast_open {
            return Err(io::Error::other("tfo unsupported"));
        }
        Ok(())
    }
}

struct RecordingDispatchObserver {
    enabled: bool,
    events: RefCell<Vec<String>>,
}

impl Default for RecordingDispatchObserver {
    fn default() -> Self {
        Self {
            enabled: true,
            events: RefCell::new(Vec::new()),
        }
    }
}

impl RecordingDispatchObserver {
    fn disabled() -> Self {
        Self {
            enabled: false,
            events: RefCell::new(Vec::new()),
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.borrow().clone()
    }
}

impl AttemptDispatchObserver for RecordingDispatchObserver {
    fn transport_retry(&self, _error: &AioductError, reason: RetryReason<'_>) {
        self.events.borrow_mut().push(format!("retry:{reason:?}"));
    }

    fn acquisition_enabled(&self) -> bool {
        self.enabled
    }

    fn acquisition_started(&self, phase: ConnectionAcquisitionPhase) {
        self.events.borrow_mut().push(format!("start:{phase:?}"));
    }

    fn acquisition_completed(&self, phase: ConnectionAcquisitionPhase) {
        self.events.borrow_mut().push(format!("complete:{phase:?}"));
    }

    fn acquisition_skipped(&self, phase: ConnectionAcquisitionPhase, reason: PhaseSkipReason) {
        self.events
            .borrow_mut()
            .push(format!("skip:{phase:?}:{reason:?}"));
    }

    fn pool_lookup(&self, result: PoolLookupResult) {
        self.events.borrow_mut().push(format!("lookup:{result:?}"));
    }

    fn acquisition_acquired(
        &self,
        resource: ConnectionAcquisitionResource,
        _connection: ConnectionAssociation,
        version: Version,
    ) {
        self.events
            .borrow_mut()
            .push(format!("acquired:{resource:?}:{version:?}"));
    }
}

#[test]
fn direct_connect_machine_is_send_for_send_engine_core() {
    fn assert_send<T: Send>() {}
    assert_send::<DirectConnectMachine<'_, BoxBodySend>>();
}

#[test]
fn dispatch_route_plan_enforces_http3_deadlines_and_adaptive_h2c_rules() {
    let mut core = empty_core();
    let https_uri: Uri = "https://example.com/resource".parse().unwrap();
    let http_uri: Uri = "http://example.com/resource".parse().unwrap();
    let budget = StaleReplayBudget::default();

    // Local mode rejects HTTP/3 explicitly.
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http3,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Local,
        },
    )
    .err()
    .expect("Local HTTP/3 must fail");
    assert!(matches!(err, AioductError::Unsupported(ref msg) if msg.contains("Local")));

    // Send mode rejects HTTP/3 on HTTP origin and without h3_endpoint.
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http3,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("HTTP/3 on HTTP must fail");
    assert!(matches!(err, AioductError::Unsupported(_)));

    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http3,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("HTTP/3 without endpoint must fail");
    assert!(matches!(err, AioductError::Unsupported(_)));

    // Expired recovery deadline fails immediately when a rejected alias is present.
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: true,
            protocol_hint: ProtocolHint::Auto,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::new(None, Some(Duration::ZERO)),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("expired recovery deadline must fail");
    assert!(matches!(err, AioductError::Timeout));

    // AdaptiveH2c over an HTTP proxy prepares H2c + Auto fallback plans and probe key.
    core.proxy_chain = Some(ProxyChain::new(vec![
        ProxyConfig::http("http://proxy.test:8080").unwrap(),
    ]));
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http3,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("HTTP/3 through proxy must fail");
    assert!(matches!(err, AioductError::Unsupported(ref msg) if msg.contains("CONNECT-UDP")));
    let plan = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::AdaptiveH2c,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Local,
        },
    )
    .expect("adaptive h2c over HTTP proxy");
    assert_eq!(plan.effective_protocol, ProtocolHint::AdaptiveH2c);
    assert!(plan.h2c_probe_key.is_none());
    assert!(matches!(plan.proxy_plan, Some(ProxyPlan::AdaptiveH2c(_))));
    assert!(plan.can_use_pooled_connection);
    assert!(plan.can_stale_retry);

    // fresh_connection_required disables pool lookup; OneShot POST disables stale retry.
    let mut replay_budget = StaleReplayBudget::default();
    assert!(replay_budget.claim(
        RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        ReplayReason::ProvenUnprocessed,
    ));
    let plan = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::POST,
            request_version: Version::HTTP_11,
            fresh_connection_required: true,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http1,
            force_addr: None,
            body_replayability: BodyReplayability::OneShot,
            budget: &replay_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("POST plan");
    assert!(!plan.can_use_pooled_connection);
    assert!(!plan.can_stale_retry);
}

#[test]
fn direct_connect_machine_https_and_plaintext_transitions() {
    let core = empty_core();
    let addrs = [addr("192.0.2.1:443"), addr("192.0.2.2:443")];

    // HTTPS direct connection.
    let mut machine =
        DirectConnectMachine::new(&core, &addrs, "example.com", true, ProtocolHint::Auto, None);
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(DirectDialTarget::Initial(slice)) if slice == addrs
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(addrs[1]))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Tls {
                server_name: "example.com",
                protocol_hint: ProtocolHint::Auto,
            },
            remote_addr,
        } if remote_addr == addrs[1]
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Ok(()))),
        DirectConnectAction::Finish(Ok(DirectConnectComplete {
            remote_addr,
            pending_h1_probe: None,
        })) if remote_addr == addrs[1]
    ));

    // Plaintext H2 prior knowledge.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs[..1],
        "example.com",
        false,
        ProtocolHint::H2c,
        None,
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(DirectDialTarget::Initial(_))
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(addrs[0]))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http2 {
                settings: H2PeerSettingsRequirement::NotRequired,
            },
            remote_addr,
        } if remote_addr == addrs[0]
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::ConnectTimeout
        ))),
        DirectConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));

    // Stepping after Finish yields invalid-transition error without panicking.
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
}

#[test]
fn direct_connect_machine_adaptive_h2c_confirm_reject_fallback_and_cached_use_h1() {
    let core = empty_core();
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("example.com"),
        ProxyRoute::Direct,
        None,
    );
    let a1 = addr("192.0.2.10:80");
    let a2 = addr("192.0.2.11:80");

    // 1. Successful probe confirms SupportsH2c.
    let addrs1 = [a1];
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs1,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(DirectDialTarget::Initial(_))
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a1))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http2 {
                settings: H2PeerSettingsRequirement::Required,
            },
            remote_addr,
        } if remote_addr == a1
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Ok(()))),
        DirectConnectAction::Finish(Ok(DirectConnectComplete {
            remote_addr,
            pending_h1_probe: None,
        })) if remote_addr == a1
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a1)),
        Some(true)
    );

    // 2. Rejected probe on a2 falls back to H1Redial(a2) and returns Some(token).
    let addrs2 = [a2];
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs2,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(DirectDialTarget::Initial(_))
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a2))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http2 {
                settings: H2PeerSettingsRequirement::Required,
            },
            ..
        }
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::Other("h2c rejected".into())
        ))),
        DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(target)) if target == a2
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a2))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http1 { commit_h1: false },
            remote_addr,
        } if remote_addr == a2
    ));
    let token = match machine.step(DirectConnectEvent::ProtocolEstablished(Ok(()))) {
        DirectConnectAction::Finish(Ok(DirectConnectComplete {
            remote_addr,
            pending_h1_probe: Some(token),
        })) => {
            assert_eq!(remote_addr, a2);
            token
        }
        _ => panic!("expected Finish(Ok) with pending H1 probe token"),
    };
    core.h2c_probe_cache.confirm_h1_endpoint(*token);
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a2)),
        Some(false)
    );

    // 3. Cached H1-only endpoint emits Http1 { commit_h1: true } directly.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs2,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(DirectDialTarget::Initial(_))
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a2))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http1 { commit_h1: true },
            remote_addr,
        } if remote_addr == a2
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Ok(()))),
        DirectConnectAction::Finish(Ok(DirectConnectComplete {
            remote_addr,
            pending_h1_probe: None,
        })) if remote_addr == a2
    ));

    // 4. Fallback redial failure drops H2cProbeToken cleanly without confirming H1Only.
    let a3 = addr("192.0.2.12:80");
    let addrs3 = [a3];
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs3,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a3))),
        DirectConnectAction::EstablishProtocol { .. }
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::Other("h2c rejected".into())
        ))),
        DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(target)) if target == a3
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Err(
            AioductError::ConnectTimeout
        ))),
        DirectConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a3)),
        None
    );

    // 5. Fallback H1 protocol establishment failure drops H2cProbeToken cleanly.
    let a4 = addr("192.0.2.13:80");
    let addrs4 = [a4];
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs4,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a4))),
        DirectConnectAction::EstablishProtocol { .. }
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::Other("h2c rejected".into())
        ))),
        DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(target)) if target == a4
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a4))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Http1 { commit_h1: false },
            ..
        }
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::Timeout
        ))),
        DirectConnectAction::Finish(Err(AioductError::Timeout))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a4)),
        None
    );

    // 6. AdaptiveH2c without a probe key returns an explicit error instead of panicking.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs4,
        "example.com",
        false,
        ProtocolHint::AdaptiveH2c,
        None,
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a4))),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
}

#[test]
fn dispatch_observer_pool_lookup_helpers_emit_expected_events() {
    let observer = RecordingDispatchObserver::default();
    observe_pool_lookup_start(false, &Some(&observer));
    observe_pool_lookup_result(false, false, &Some(&observer));
    observe_pool_lookup_start(true, &Some(&observer));
    observe_pool_lookup_result(true, true, &Some(&observer));
    observe_pool_lookup_start(true, &Some(&observer));
    observe_pool_lookup_result(true, false, &Some(&observer));
    observe_pool_lookup_start(true, &None::<&RecordingDispatchObserver>);
    observe_pool_lookup_result(true, true, &None::<&RecordingDispatchObserver>);

    let disabled = RecordingDispatchObserver::disabled();
    observe_pool_lookup_start(false, &Some(&disabled));
    observe_pool_lookup_start(true, &Some(&disabled));
    observe_pool_lookup_result(true, true, &Some(&disabled));
    assert!(disabled.events().is_empty());

    assert_eq!(
        observer.events(),
        vec![
            "skip:PoolLookup:BypassedByConfiguration",
            "start:PoolLookup",
            "complete:PoolLookup",
            "lookup:Hit",
            "start:PoolLookup",
            "complete:PoolLookup",
            "lookup:Miss",
        ]
    );
}

#[test]
fn dispatch_route_plan_covers_adaptive_h2c_matrix_force_addr_reuse_and_deadlines() {
    let mut core = empty_core();
    let http_uri: Uri = "http://example.com/path".parse().unwrap();
    let https_uri: Uri = "https://example.com/path".parse().unwrap();
    let forced = addr("192.0.2.77:8080");
    let fresh_budget = StaleReplayBudget::default();

    // Fresh budget with zero total timeout does not trigger recovery deadline in resolve.
    let direct_http = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::AdaptiveH2c,
            force_addr: Some(forced),
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::new(None, Some(Duration::ZERO)),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("direct adaptive h2c HTTP plan");
    assert!(!direct_http.is_https());
    assert!(!direct_http.is_proxied);
    assert_eq!(direct_http.effective_protocol, ProtocolHint::AdaptiveH2c);
    assert!(direct_http.proxy_plan.is_none());
    assert_eq!(direct_http.pool_key.forced_addr, Some(forced));
    let forced_probe_key = direct_http
        .h2c_probe_key
        .as_deref()
        .expect("direct HTTP adaptive h2c sets probe key");
    let unforced_http = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::AdaptiveH2c,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("unforced direct adaptive h2c HTTP plan");
    assert_ne!(
        forced_probe_key,
        unforced_http.h2c_probe_key.as_deref().unwrap()
    );

    // Direct HTTPS with AdaptiveH2c keeps is_https and omits h2c_probe_key.
    let direct_https = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::AdaptiveH2c,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("direct HTTPS plan");
    assert!(direct_https.is_https());
    assert!(direct_https.h2c_probe_key.is_none());
    assert!(direct_https.proxy_plan.is_none());

    // AdaptiveH2c over an HTTPS proxy downgrades to Auto + ProxyPlan::Standard.
    core.proxy_chain = Some(ProxyChain::new(vec![
        ProxyConfig::http("http://proxy.test:8080").unwrap(),
    ]));
    let proxied_https = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::AdaptiveH2c,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("proxied HTTPS plan");
    assert!(proxied_https.is_https());
    assert!(proxied_https.is_proxied);
    assert_eq!(proxied_https.effective_protocol, ProtocolHint::Auto);
    assert!(proxied_https.h2c_probe_key.is_none());
    assert!(matches!(
        proxied_https.proxy_plan,
        Some(ProxyPlan::Standard(_))
    ));
    core.proxy_chain = None;

    // Isolated reuse/stale-retry policy flags.
    core.no_connection_reuse = true;
    let no_reuse = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http1,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("no_connection_reuse plan");
    assert!(!no_reuse.can_use_pooled_connection);
    assert!(!no_reuse.can_stale_retry);
    core.no_connection_reuse = false;

    let fresh_only = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::POST,
            request_version: Version::HTTP_11,
            fresh_connection_required: true,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http1,
            force_addr: None,
            body_replayability: BodyReplayability::Replayable,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("fresh_connection_required replayable POST plan");
    assert!(!fresh_only.can_use_pooled_connection);
    assert!(fresh_only.can_stale_retry);

    let oneshot_get = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http1,
            force_addr: None,
            body_replayability: BodyReplayability::OneShot,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .expect("oneshot GET plan");
    assert!(oneshot_get.can_use_pooled_connection);
    assert!(!oneshot_get.can_stale_retry);

    // Claimed replay budget enforces expired FirstByte recovery deadline as ReadTimeout.
    let mut claimed_budget = StaleReplayBudget::default();
    assert!(claimed_budget.claim(
        RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        ReplayReason::AmbiguousTransportFailure,
    ));
    let fb = expired_first_byte();
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &http_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_11,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Auto,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &claimed_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: Some(&fb),
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("expired FirstByte recovery deadline must fail");
    assert!(matches!(err, AioductError::ReadTimeout));

    // Explicit HTTP/3 request conflicting with Http1 hint fails.
    let err = DispatchRoutePlan::resolve(
        &core,
        DispatchRouteInput {
            original_uri: &https_uri,
            request_method: &Method::GET,
            request_version: Version::HTTP_3,
            fresh_connection_required: false,
            has_rejected_alias: false,
            protocol_hint: ProtocolHint::Http1,
            force_addr: None,
            body_replayability: BodyReplayability::Empty,
            budget: &fresh_budget,
            timeouts: AttemptTimeouts::default(),
            first_byte_timeout: None,
            mode: DispatchMode::Send,
        },
    )
    .err()
    .expect("HTTP/3 request with Http1 hint must fail");
    assert!(matches!(err, AioductError::Unsupported(_)));

    #[cfg(unix)]
    {
        let mut unix_core = empty_core();
        unix_core.unix_socket = Some(std::path::PathBuf::from("/tmp/aioduct-test.sock"));
        let err = DispatchRoutePlan::resolve(
            &unix_core,
            DispatchRouteInput {
                original_uri: &https_uri,
                request_method: &Method::GET,
                request_version: Version::HTTP_11,
                fresh_connection_required: false,
                has_rejected_alias: false,
                protocol_hint: ProtocolHint::Http3,
                force_addr: None,
                body_replayability: BodyReplayability::Empty,
                budget: &fresh_budget,
                timeouts: AttemptTimeouts::default(),
                first_byte_timeout: None,
                mode: DispatchMode::Send,
            },
        )
        .err()
        .expect("HTTP/3 over Unix socket must fail");
        assert!(matches!(err, AioductError::Unsupported(ref msg) if msg.contains("Unix")));
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        let mut vf_budget = StaleReplayBudget::default();
        assert!(vf_budget.claim(
            RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
            ReplayReason::VersionFallback,
        ));
        let send_plan = DispatchRoutePlan::resolve(
            &core,
            DispatchRouteInput {
                original_uri: &https_uri,
                request_method: &Method::GET,
                request_version: Version::HTTP_11,
                fresh_connection_required: false,
                has_rejected_alias: false,
                protocol_hint: ProtocolHint::Http3,
                force_addr: None,
                body_replayability: BodyReplayability::Empty,
                budget: &vf_budget,
                timeouts: AttemptTimeouts::default(),
                first_byte_timeout: None,
                mode: DispatchMode::Send,
            },
        )
        .expect("Send version_fallback downgrades Http3 to Http1");
        assert!(send_plan.version_fallback);
        assert_eq!(send_plan.effective_protocol, ProtocolHint::Http1);
        assert_eq!(send_plan.pool_key.protocol, ProtocolHint::Http1);

        let local_plan = DispatchRoutePlan::resolve(
            &core,
            DispatchRouteInput {
                original_uri: &https_uri,
                request_method: &Method::GET,
                request_version: Version::HTTP_11,
                fresh_connection_required: false,
                has_rejected_alias: false,
                protocol_hint: ProtocolHint::Auto,
                force_addr: None,
                body_replayability: BodyReplayability::Empty,
                budget: &vf_budget,
                timeouts: AttemptTimeouts::default(),
                first_byte_timeout: None,
                mode: DispatchMode::Local,
            },
        )
        .expect("Local ignores H3 version_fallback");
        assert!(!local_plan.version_fallback);
        assert_eq!(local_plan.effective_protocol, ProtocolHint::Auto);
    }
}

#[test]
fn direct_connect_machine_covers_plaintext_modes_wrong_redial_addr_and_unexpected_events() {
    let core = empty_core();
    let a1 = addr("192.0.2.30:80");
    let a2 = addr("192.0.2.31:80");
    let addrs = [a1];
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("edge.example"),
        ProxyRoute::Direct,
        None,
    );

    // Initial dial failure terminates cleanly.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::Auto,
        None,
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Err(
            AioductError::ConnectTimeout
        ))),
        DirectConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));

    // Plaintext Auto and Http1 both request Http1 { commit_h1: false }; Http2 requests NotRequired.
    for (hint, expect_h2) in [
        (ProtocolHint::Auto, false),
        (ProtocolHint::Http1, false),
        (ProtocolHint::Http2, true),
    ] {
        let mut machine =
            DirectConnectMachine::new(&core, &addrs, "edge.example", false, hint, None);
        assert!(matches!(
            machine.step(DirectConnectEvent::Start),
            DirectConnectAction::DialTcp(_)
        ));
        let action = machine.step(DirectConnectEvent::Dialed(Ok(a1)));
        if expect_h2 {
            assert!(matches!(
                action,
                DirectConnectAction::EstablishProtocol {
                    protocol: DirectOriginProtocol::Http2 {
                        settings: H2PeerSettingsRequirement::NotRequired,
                    },
                    remote_addr,
                } if remote_addr == a1
            ));
        } else {
            assert!(matches!(
                action,
                DirectConnectAction::EstablishProtocol {
                    protocol: DirectOriginProtocol::Http1 { commit_h1: false },
                    remote_addr,
                } if remote_addr == a1
            ));
        }
    }

    // HTTPS with AdaptiveH2c and no probe_key still takes TLS cleanly.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        true,
        ProtocolHint::AdaptiveH2c,
        None,
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a1))),
        DirectConnectAction::EstablishProtocol {
            protocol: DirectOriginProtocol::Tls {
                server_name: "edge.example",
                protocol_hint: ProtocolHint::AdaptiveH2c,
            },
            ..
        }
    ));

    // DialingH1Fallback rejects an unexpected redial address and drops probe token cleanly.
    let mut machine = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    assert!(matches!(
        machine.step(DirectConnectEvent::Start),
        DirectConnectAction::DialTcp(_)
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a1))),
        DirectConnectAction::EstablishProtocol { .. }
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::ProtocolEstablished(Err(
            AioductError::Other("h2c rejected".into())
        ))),
        DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(target)) if target == a1
    ));
    assert!(matches!(
        machine.step(DirectConnectEvent::Dialed(Ok(a2))),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a1)),
        None
    );

    // Unexpected events in Init, DialingInitial, ProbingH2c, DialingH1Fallback, and Establishing
    // all terminate cleanly without panicking or poisoning H2cProbeCache.
    let mut m_init = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::Auto,
        None,
    );
    assert!(matches!(
        m_init.step(DirectConnectEvent::Dialed(Ok(a1))),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));

    let mut m_dial = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::Auto,
        None,
    );
    let _ = m_dial.step(DirectConnectEvent::Start);
    assert!(matches!(
        m_dial.step(DirectConnectEvent::Start),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));

    let mut m_probe = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    let _ = m_probe.step(DirectConnectEvent::Start);
    let _ = m_probe.step(DirectConnectEvent::Dialed(Ok(a1)));
    assert!(matches!(
        m_probe.step(DirectConnectEvent::Dialed(Ok(a1))),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a1)),
        None
    );

    let mut m_fallback = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    let _ = m_fallback.step(DirectConnectEvent::Start);
    let _ = m_fallback.step(DirectConnectEvent::Dialed(Ok(a1)));
    let _ = m_fallback.step(DirectConnectEvent::ProtocolEstablished(Err(
        AioductError::Other("h2c rejected".into()),
    )));
    assert!(matches!(
        m_fallback.step(DirectConnectEvent::ProtocolEstablished(Ok(()))),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a1)),
        None
    );

    let mut m_est = DirectConnectMachine::new(
        &core,
        &addrs,
        "edge.example",
        false,
        ProtocolHint::AdaptiveH2c,
        Some(&probe_key),
    );
    let _ = m_est.step(DirectConnectEvent::Start);
    let _ = m_est.step(DirectConnectEvent::Dialed(Ok(a1)));
    let _ = m_est.step(DirectConnectEvent::ProtocolEstablished(Err(
        AioductError::Other("h2c rejected".into()),
    )));
    let _ = m_est.step(DirectConnectEvent::Dialed(Ok(a1)));
    assert!(matches!(
        m_est.step(DirectConnectEvent::Start),
        DirectConnectAction::Finish(Err(AioductError::Other(_)))
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.endpoint(a1)),
        None
    );
}

#[test]
fn dispatch_helpers_cover_observer_acquired_socket_config_finalize_and_fresh_replay_head() {
    let mut core = empty_core_for::<BoxBodySend>();
    let remote = addr("192.0.2.50:443");
    let existing = addr("192.0.2.51:443");

    // observe_connection_acquired differentiates H1 Connection vs H2 Stream and honors gating.
    let (mut h1_conn, _h1_driver) = sync_h1_conn();
    let (h2_conn, _h2_exit, _h2_driver) = sync_h2_conn();
    let observer = RecordingDispatchObserver::default();
    let disabled = RecordingDispatchObserver::disabled();
    observe_connection_acquired(&h1_conn, &Some(&observer));
    observe_connection_acquired(&h2_conn, &Some(&observer));
    observe_connection_acquired(&h1_conn, &Some(&disabled));
    observe_connection_acquired(&h2_conn, &None::<&RecordingDispatchObserver>);
    assert_eq!(
        observer.events(),
        vec!["acquired:Connection:HTTP/1.1", "acquired:Stream:HTTP/2.0",]
    );
    assert!(disabled.events().is_empty());

    // configure_tcp_socket forwards options, ignores TFO failure, and attaches remote_addr on error.
    core.tcp_keepalive = Some(Duration::from_secs(30));
    core.tcp_keepalive_interval = Some(Duration::from_secs(10));
    core.tcp_keepalive_retries = Some(3);
    core.tcp_fast_open = true;
    let ok_sock = MockSocketConfig {
        fail_fast_open: true,
        ..Default::default()
    };
    configure_tcp_socket(&core, &ok_sock, remote).expect("TFO failure is ignored");
    assert_eq!(
        ok_sock.keepalive_calls.borrow().as_slice(),
        &[(
            Duration::from_secs(30),
            Some(Duration::from_secs(10)),
            Some(3)
        )]
    );
    assert_eq!(*ok_sock.fast_open_calls.borrow(), 1);

    let bad_keepalive = MockSocketConfig {
        fail_keepalive: true,
        ..Default::default()
    };
    let err = configure_tcp_socket(&core, &bad_keepalive, remote)
        .expect_err("keepalive failure must propagate");
    assert_eq!(err.remote_addr(), Some(remote));

    #[cfg(target_os = "linux")]
    {
        core.interface = Some("eth0".to_owned());
        let bad_bind = MockSocketConfig {
            fail_bind_device: true,
            ..Default::default()
        };
        let err = configure_tcp_socket(&core, &bad_bind, remote)
            .expect_err("bind_device failure must propagate");
        assert_eq!(err.remote_addr(), Some(remote));
        assert_eq!(bad_bind.bind_device_calls.borrow().as_slice(), &["eth0"]);
        core.interface = None;
    }

    // finalize_direct_connection fills unset remote_addr, preserves existing, and attaches candidate.
    let key = test_pool_key("https://example.com/resource", ProtocolHint::Auto);
    let (dials, _active) = core.pool.reserve_tcp(&key).unwrap();
    let (candidate, _ticket, _observe) = dials
        .start::<SyncTestRuntime>()
        .now_or_never()
        .expect("reserved candidate resolves immediately")
        .unwrap();
    finalize_direct_connection(&mut h1_conn, candidate, remote);
    assert_eq!(h1_conn.remote_addr, Some(remote));
    assert!(h1_conn.physical_id.is_some());

    let (mut preset_conn, _preset_driver) = sync_h1_conn();
    preset_conn.remote_addr = Some(existing);
    let (dials2, _active2) = core.pool.reserve_tcp(&key).unwrap();
    let (candidate2, _ticket2, _observe2) = dials2
        .start::<SyncTestRuntime>()
        .now_or_never()
        .expect("reserved candidate resolves immediately")
        .unwrap();
    finalize_direct_connection(&mut preset_conn, candidate2, remote);
    assert_eq!(preset_conn.remote_addr, Some(existing));
    assert!(preset_conn.physical_id.is_some());

    // capture_fresh_replay_head truth table.
    let get_req = make_send_request(Method::GET, "https://example.com/resource");
    let post_req = make_send_request(Method::POST, "https://example.com/resource");
    let fresh_budget = StaleReplayBudget::default();
    let mut used_budget = StaleReplayBudget::default();
    assert!(used_budget.claim(
        RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        ReplayReason::ProvenUnprocessed,
    ));

    assert!(
        capture_fresh_replay_head(
            &h1_conn,
            &get_req,
            &fresh_budget,
            RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        )
        .is_none()
    );
    let captured_get = capture_fresh_replay_head(
        &h2_conn,
        &get_req,
        &fresh_budget,
        RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
    )
    .expect("H2 GET Empty captures head");
    assert_eq!(captured_get.method(), &Method::GET);

    let captured_post = capture_fresh_replay_head(
        &h2_conn,
        &post_req,
        &fresh_budget,
        RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable),
    )
    .expect("H2 replayable POST captures head for ProvenUnprocessed");
    assert_eq!(captured_post.method(), &Method::POST);

    assert!(
        capture_fresh_replay_head(
            &h2_conn,
            &post_req,
            &fresh_budget,
            RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot),
        )
        .is_none()
    );
    assert!(
        capture_fresh_replay_head(
            &h2_conn,
            &get_req,
            &fresh_budget,
            RequestReplayPolicy::new(&Method::GET, BodyReplayability::OneShot),
        )
        .is_none()
    );
    assert!(
        capture_fresh_replay_head(
            &h2_conn,
            &get_req,
            &used_budget,
            RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        )
        .is_none()
    );
}

#[test]
fn classify_pooled_send_result_covers_responses_coalesced_421_recovered_and_stale_retries() {
    let core = empty_core_for::<BoxBodySend>();
    let uri: Uri = "https://example.com/resource".parse().unwrap();
    let key = test_pool_key("https://example.com/resource", ProtocolHint::Auto);
    let remote = addr("192.0.2.60:443");
    let observer = RecordingDispatchObserver::default();

    // 1. Ok(200) attaches remote_addr & tls_info without RejectedAlias.
    let (mut h1_conn, _h1_driver) = sync_h1_conn();
    h1_conn.remote_addr = Some(remote);
    h1_conn.tls_info = Some(Arc::new(TlsInfo::for_test(
        "TLSv1.3",
        "TLS13_AES_256_GCM_SHA384",
    )));
    let mut budget = StaleReplayBudget::default();
    let ctx = PooledSendContext {
        original_uri: &uri,
        host: "example.com",
        pool_key: &key,
        coalesced: false,
        allow_h3_version_fallback: false,
        replay_policy: RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
        timeouts: AttemptTimeouts::default(),
        first_byte_timeout: None,
    };
    let resp = match classify_pooled_send_result(
        &core,
        &mut h1_conn,
        Ok(make_test_response(StatusCode::OK)),
        None,
        &mut budget,
        &ctx,
        &Some(&observer),
    )
    .expect("Ok(200)")
    {
        PooledSendDecision::Response(resp) => resp,
        _ => panic!("expected Response"),
    };
    assert_eq!(resp.remote_addr(), Some(remote));
    assert_eq!(
        resp.tls_info().and_then(TlsInfo::tls_version),
        Some("TLSv1.3")
    );
    assert!(resp.extensions().get::<Arc<RejectedAlias>>().is_none());

    // 2. Ok(421) inserts RejectedAlias iff coalesced == true.
    let mut coalesced_ctx = PooledSendContext {
        coalesced: true,
        ..ctx
    };
    let resp_421 = match classify_pooled_send_result(
        &core,
        &mut h1_conn,
        Ok(make_test_response(StatusCode::MISDIRECTED_REQUEST)),
        None,
        &mut budget,
        &coalesced_ctx,
        &Some(&observer),
    )
    .expect("coalesced 421")
    {
        PooledSendDecision::Response(resp) => resp,
        _ => panic!("expected Response"),
    };
    assert!(resp_421.extensions().get::<Arc<RejectedAlias>>().is_some());

    coalesced_ctx.coalesced = false;
    let resp_421_direct = match classify_pooled_send_result(
        &core,
        &mut h1_conn,
        Ok(make_test_response(StatusCode::MISDIRECTED_REQUEST)),
        None,
        &mut budget,
        &coalesced_ctx,
        &Some(&observer),
    )
    .expect("non-coalesced 421")
    {
        PooledSendDecision::Response(resp) => resp,
        _ => panic!("expected Response"),
    };
    assert!(
        resp_421_direct
            .extensions()
            .get::<Arc<RejectedAlias>>()
            .is_none()
    );

    // 3. PooledSendError::Recovered on H1 (even OneShot POST) returns ContinueFresh.
    let oneshot_post_ctx = PooledSendContext {
        replay_policy: RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot),
        ..coalesced_ctx
    };
    let retries_before = core.pool.snapshot().stale_reuse_retries;
    let decision = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h1_conn,
        Err(PooledSendError::Recovered {
            error: AioductError::Io(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
            request: Box::new(make_send_request(
                Method::POST,
                "https://example.com/resource",
            )),
        }),
        None,
        &mut budget,
        &oneshot_post_ctx,
        &Some(&observer),
    )
    .expect("H1 recovered");
    assert!(matches!(
        decision,
        PooledSendDecision::ContinueFresh {
            clear_h3_alt_svc: false,
            ..
        }
    ));
    assert_eq!(core.pool.snapshot().stale_reuse_retries, retries_before + 1);
    assert_eq!(budget.reason(), None);

    // 4. PooledSendError::Recovered on H2 returns Retry on first claim, then fails once exhausted.
    let (mut h2_conn, _h2_exit, _h2_driver) = sync_h2_conn();
    let mut h2_budget = StaleReplayBudget::default();
    let retries_before = core.pool.snapshot().stale_reuse_retries;
    let decision = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h2_conn,
        Err(PooledSendError::Recovered {
            error: AioductError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
            request: Box::new(make_send_request(
                Method::GET,
                "https://example.com/resource",
            )),
        }),
        None,
        &mut h2_budget,
        &coalesced_ctx,
        &Some(&observer),
    )
    .expect("H2 recovered");
    assert!(matches!(decision, PooledSendDecision::Retry(_)));
    assert_eq!(core.pool.snapshot().stale_reuse_retries, retries_before + 1);

    let err = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h2_conn,
        Err(PooledSendError::Recovered {
            error: AioductError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "closed again")),
            request: Box::new(make_send_request(
                Method::GET,
                "https://example.com/resource",
            )),
        }),
        None,
        &mut h2_budget,
        &coalesced_ctx,
        &Some(&observer),
    )
    .err()
    .expect("exhausted H2 budget must fail");
    assert!(matches!(err, AioductError::Io(_)));
    assert_eq!(core.pool.snapshot().stale_reuse_retries, retries_before + 1);

    // 5. Expired recovery deadline on Recovered fails without incrementing stale_reuse_retries.
    let expired_ctx = PooledSendContext {
        timeouts: AttemptTimeouts::new(None, Some(Duration::ZERO)),
        ..coalesced_ctx
    };
    let mut fresh_budget = StaleReplayBudget::default();
    let retries_before = core.pool.snapshot().stale_reuse_retries;
    let err = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h1_conn,
        Err(PooledSendError::Recovered {
            error: AioductError::Io(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
            request: Box::new(make_send_request(
                Method::GET,
                "https://example.com/resource",
            )),
        }),
        None,
        &mut fresh_budget,
        &expired_ctx,
        &Some(&observer),
    )
    .err()
    .expect("expired recovery deadline must fail");
    assert!(matches!(err, AioductError::Timeout));
    assert_eq!(core.pool.snapshot().stale_reuse_retries, retries_before);

    // 6. Stale IO failure on H1 + replayable GET emits StaleConnection retry and RebuildAndRetry.
    let saved_get = ReplayableRequestHead::capture(&make_send_request(
        Method::GET,
        "https://example.com/resource",
    ));
    let mut stale_budget = StaleReplayBudget::default();
    let stale_observer = RecordingDispatchObserver::default();
    let retries_before = core.pool.snapshot().stale_reuse_retries;
    let decision = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h1_conn,
        Err(PooledSendError::Failed(AioductError::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "stale",
        )))),
        Some(saved_get),
        &mut stale_budget,
        &coalesced_ctx,
        &Some(&stale_observer),
    )
    .expect("stale H1 GET retries");
    assert!(matches!(
        decision,
        PooledSendDecision::RebuildAndRetry {
            return_as_retry: false,
            ..
        }
    ));
    assert_eq!(core.pool.snapshot().stale_reuse_retries, retries_before + 1);
    assert_eq!(stale_observer.events(), vec!["retry:StaleConnection"]);

    // 7. Stale H2 failure on non-idempotent POST is denied and retires the shared H2 transport.
    let post_key = test_pool_key("https://example.com/resource", ProtocolHint::Http2);
    let (h2_goaway_conn, exit, h2_driver) = sync_h2_conn();
    exit.finish(true);
    let (mut h2_goaway_conn, _notify_post) = core.share_multiplex(&post_key, h2_goaway_conn, true);
    drop(h2_driver);
    let goaway_err = make_closed_h2_error(&mut h2_goaway_conn);
    let post_ctx = PooledSendContext {
        pool_key: &post_key,
        replay_policy: RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable),
        ..coalesced_ctx
    };
    let saved_post = ReplayableRequestHead::capture(&make_send_request(
        Method::POST,
        "https://example.com/resource",
    ));
    let mut post_budget = StaleReplayBudget::default();
    let post_observer = RecordingDispatchObserver::default();
    let err = classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut h2_goaway_conn,
        Err(PooledSendError::Failed(goaway_err)),
        Some(saved_post),
        &mut post_budget,
        &post_ctx,
        &Some(&post_observer),
    )
    .err()
    .expect("ambiguous POST retry must be denied");
    assert!(matches!(err, AioductError::Hyper(_)));
    assert!(
        core.pool.checkout(&post_key).is_none(),
        "denied POST GOAWAY must retire shared H2 transport from pool"
    );
    assert_eq!(post_budget.reason(), None);
    assert!(post_observer.events().is_empty());
}

#[test]
fn classify_fresh_send_result_covers_probe_confirmation_goaway_and_fatal_h2_eviction() {
    let core = empty_core_for::<BoxBodySend>();
    let remote = addr("192.0.2.70:80");
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("fresh.example"),
        ProxyRoute::Direct,
        None,
    );

    // 1. Ok(resp) confirms H1Only probe token and attaches remote_addr & tls_info.
    let ep_ok = probe_key.endpoint(remote);
    let token_ok = match core.h2c_probe_cache.begin_endpoint_probe(ep_ok.clone()) {
        H2cProbeAction::Probe(mut token) => {
            core.h2c_probe_cache.reject_h2c_endpoint(&mut token);
            token
        }
        H2cProbeAction::UseH1 => panic!("expected Probe"),
    };
    let (mut h1_conn, _h1_driver) = sync_h1_conn();
    h1_conn.remote_addr = Some(remote);
    h1_conn.tls_info = Some(Arc::new(TlsInfo::for_test(
        "TLSv1.3",
        "TLS13_CHACHA20_POLY1305_SHA256",
    )));
    let resp = match classify_fresh_send_result(
        &core,
        &mut h1_conn,
        Ok(make_test_response(StatusCode::OK)),
        None,
        Some(token_ok),
    )
    .expect("fresh Ok")
    {
        FreshSendDecision::Response(resp) => resp,
        _ => panic!("expected Response"),
    };
    assert_eq!(resp.remote_addr(), Some(remote));
    assert_eq!(
        resp.tls_info().and_then(TlsInfo::cipher_suite),
        Some("TLS13_CHACHA20_POLY1305_SHA256")
    );
    assert_eq!(core.h2c_probe_cache.lookup_endpoint(&ep_ok), Some(false));

    // 2. Err drops pending_h1_probe without confirming H1Only.
    let ep_err = probe_key.endpoint(addr("192.0.2.71:80"));
    let token_err = match core.h2c_probe_cache.begin_endpoint_probe(ep_err.clone()) {
        H2cProbeAction::Probe(mut token) => {
            core.h2c_probe_cache.reject_h2c_endpoint(&mut token);
            token
        }
        H2cProbeAction::UseH1 => panic!("expected Probe"),
    };
    let err = classify_fresh_send_result::<_, crate::mode::SendMode>(
        &core,
        &mut h1_conn,
        Err(AioductError::Timeout),
        None,
        Some(token_err),
    )
    .err()
    .expect("fresh Err");
    assert!(matches!(err, AioductError::Timeout));
    assert_eq!(core.h2c_probe_cache.lookup_endpoint(&ep_err), None);

    // 3. Fresh H2 GOAWAY retires multiplex transport and recovers GET via AmbiguousTransportFailure.
    let key = test_pool_key("https://fresh.example/", ProtocolHint::Http2);
    let (h2_goaway, exit, h2_driver) = sync_h2_conn();
    exit.finish(true);
    let (mut h2_goaway, _notify) = core.share_multiplex(&key, h2_goaway, true);
    drop(h2_driver);
    let goaway_err = make_closed_h2_error(&mut h2_goaway);
    let saved_get =
        ReplayableRequestHead::capture(&make_send_request(Method::GET, "https://fresh.example/"));
    let recovery = match classify_fresh_send_result::<_, crate::mode::SendMode>(
        &core,
        &mut h2_goaway,
        Err(goaway_err),
        Some(saved_get),
        None,
    )
    .expect("fresh H2 GOAWAY recovers")
    {
        FreshSendDecision::RecoverH2(recovery) => recovery,
        _ => panic!("expected RecoverH2"),
    };
    assert!(
        core.pool.checkout(&key).is_none(),
        "GOAWAY must retire shared H2 transport from pool"
    );
    let mut budget = StaleReplayBudget::default();
    let mut retry_reasons = Vec::new();
    let (head, _deadline) = recovery
        .claim(
            &mut budget,
            &core.pool,
            BodyReplayability::Empty,
            AttemptTimeouts::default(),
            None,
            |_, reason| retry_reasons.push(format!("{reason:?}")),
        )
        .expect("GET claims AmbiguousTransportFailure recovery");
    assert_eq!(head.method(), &Method::GET);
    assert_eq!(retry_reasons, vec!["StaleConnection"]);

    // 4. Fresh H2 non-GOAWAY fatal send error also retires shared H2 transport from pool.
    let key_fatal = test_pool_key("https://fatal.example/", ProtocolHint::Http2);
    let (h2_fatal, _fatal_exit, h2_driver_fatal) = sync_h2_conn();
    let (mut h2_fatal, _notify_fatal) = core.share_multiplex(&key_fatal, h2_fatal, true);
    drop(h2_driver_fatal);
    let fatal_err = make_closed_h2_error(&mut h2_fatal);
    let err = classify_fresh_send_result::<_, crate::mode::SendMode>(
        &core,
        &mut h2_fatal,
        Err(fatal_err),
        None,
        None,
    )
    .err()
    .expect("fatal non-GOAWAY fresh H2 error propagates");
    assert!(matches!(err, AioductError::Hyper(_)));
    assert!(
        core.pool.checkout(&key_fatal).is_none(),
        "fatal non-GOAWAY send error must retire shared H2 transport from pool"
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn classify_pooled_and_fresh_h2_refused_stream_recovers_without_retiring_connection() {
    let core = empty_core_for::<BoxBodySend>();
    let key = test_pool_key("https://refused.example/", ProtocolHint::Http2);
    let uri: Uri = "https://refused.example/submit".parse().unwrap();

    let (client_io, server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut h2_server = h2::server::handshake(server_io).await.unwrap();
        while let Some(next) = h2_server.accept().await {
            let (_req, mut respond) = next.unwrap();
            respond.send_reset(h2::Reason::REFUSED_STREAM);
        }
    });

    let (sender, driver) = hyper::client::conn::http2::handshake::<_, _, H2Body<BoxBodySend>>(
        crate::runtime::executor::poll_executor::<crate::runtime::tokio_rt::TokioRuntime>(),
        crate::runtime::tokio_rt::TokioIo::new(client_io),
    )
    .await
    .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = driver.await;
    });
    let group = TaskGroup::default();
    let _driver_exit = group.register_h2_driver();
    let mut pooled_h2 = PooledConnection::new_h2(sender);
    pooled_h2.task_group = Some(group);
    let (mut shared_conn, _notify) = core.share_multiplex(&key, pooled_h2, true);

    // Send 1: pooled REFUSED_STREAM -> RecoverH2(ProvenUnprocessed), connection stays pooled.
    let err1 = match &mut shared_conn.conn {
        crate::pool::HttpConnection::H2(sender) => sender
            .send_request(
                make_send_request(Method::POST, "https://refused.example/submit")
                    .map(H2Body::untracked),
            )
            .await
            .err()
            .map(AioductError::from)
            .expect("server must reset stream with REFUSED_STREAM"),
        _ => panic!("expected H2"),
    };
    let saved_post = ReplayableRequestHead::capture(&make_send_request(
        Method::POST,
        "https://refused.example/submit",
    ));
    let ctx = PooledSendContext {
        original_uri: &uri,
        host: "refused.example",
        pool_key: &key,
        coalesced: false,
        allow_h3_version_fallback: false,
        replay_policy: RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable),
        timeouts: AttemptTimeouts::default(),
        first_byte_timeout: None,
    };
    let mut budget = StaleReplayBudget::default();
    let observer = RecordingDispatchObserver::default();
    let recovery = match classify_pooled_send_result::<_, crate::mode::SendMode, _>(
        &core,
        &mut shared_conn,
        Err(PooledSendError::Failed(err1)),
        Some(saved_post),
        &mut budget,
        &ctx,
        &Some(&observer),
    )
    .expect("pooled REFUSED_STREAM recovers")
    {
        PooledSendDecision::RecoverH2(recovery) => recovery,
        _ => panic!("expected RecoverH2"),
    };
    let (head, _) = recovery
        .claim(
            &mut budget,
            &core.pool,
            BodyReplayability::Replayable,
            AttemptTimeouts::default(),
            None,
            |_, _| {},
        )
        .expect("ProvenUnprocessed permits replayable POST");
    assert_eq!(head.method(), &Method::POST);
    assert!(
        core.pool.checkout(&key).is_some(),
        "REFUSED_STREAM must not retire a healthy H2 connection"
    );

    // Send 2: fresh REFUSED_STREAM -> RecoverH2(ProvenUnprocessed), connection stays pooled.
    let err2 = match &mut shared_conn.conn {
        crate::pool::HttpConnection::H2(sender) => sender
            .send_request(
                make_send_request(Method::POST, "https://refused.example/submit")
                    .map(H2Body::untracked),
            )
            .await
            .err()
            .map(AioductError::from)
            .expect("server must reset second stream with REFUSED_STREAM"),
        _ => panic!("expected H2"),
    };
    let saved_post2 = ReplayableRequestHead::capture(&make_send_request(
        Method::POST,
        "https://refused.example/submit",
    ));
    let recovery2 = match classify_fresh_send_result::<_, crate::mode::SendMode>(
        &core,
        &mut shared_conn,
        Err(err2),
        Some(saved_post2),
        None,
    )
    .expect("fresh REFUSED_STREAM recovers")
    {
        FreshSendDecision::RecoverH2(recovery) => recovery,
        _ => panic!("expected RecoverH2"),
    };
    let mut budget2 = StaleReplayBudget::default();
    let (head2, _) = recovery2
        .claim(
            &mut budget2,
            &core.pool,
            BodyReplayability::Replayable,
            AttemptTimeouts::default(),
            None,
            |_, _| {},
        )
        .expect("fresh ProvenUnprocessed permits replayable POST");
    assert_eq!(head2.method(), &Method::POST);
    assert!(
        core.pool.checkout(&key).is_some(),
        "fresh REFUSED_STREAM must not retire a healthy H2 connection"
    );

    driver_task.abort();
    server.abort();
}
