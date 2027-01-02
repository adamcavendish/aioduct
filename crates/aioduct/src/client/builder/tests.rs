use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use http::Uri;
use http::header::{
    ACCEPT_ENCODING, CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, STRICT_TRANSPORT_SECURITY,
    USER_AGENT,
};
use http::uri::{Authority, Scheme};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::address_family::AddressFamily;
use crate::auto_tune::AutoTuneConfig;
use crate::cache::HttpCache;
use crate::client::AttemptTimeouts;
use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::cookie::CookieJar;
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeAction, H2cProbeKey};
use crate::hsts::HstsStore;
use crate::http2::Http2Config;
use crate::message_signatures::MessageSignatureConfig;
use crate::mode::{EngineMode, LocalMode, SendMode};
use crate::netrc::Netrc;
use crate::observer::{
    Interest, NoopConnectionObservation, NoopObserver, NoopRequestObservation, Observer,
    RequestInfo,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::pool::PoolOrigin;
use crate::pool::{PoolKey, ProtocolHint, ProxyRoute};
use crate::proxy::{ProxyChain, ProxyConfig, ProxySettings};
use crate::redirect::{RedirectAuthContext, RedirectPolicy};
use crate::retry::RetryConfig;
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::{
    ConnectorLocal, ConnectorSend, EndpointOutcome, EndpointQuery, EndpointSelection, Resolve,
    ResolvePlan, ResolveRequest, RuntimeCompletion, SocketConfig, StaticResolver,
    TransportLifetime,
};
use crate::throttle::RateLimiter;

use super::{BuildEngineMode, HttpEngine, HttpEngineBuilder};

struct NoopStream;

impl Read for NoopStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        unreachable!("NoopStream is never read")
    }
}

impl Write for NoopStream {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        unreachable!("NoopStream is never written")
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unreachable!("NoopStream is never flushed")
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unreachable!("NoopStream is never shut down")
    }
}

impl SocketConfig for NoopStream {
    fn set_keepalive(&self, _: Duration, _: Option<Duration>, _: Option<u32>) -> io::Result<()> {
        unreachable!("NoopStream does not configure sockets")
    }
}

#[derive(Clone, Default)]
struct NoopSendConnector;

impl ConnectorSend for NoopSendConnector {
    type Stream = NoopStream;

    async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
        unreachable!("NoopSendConnector does not dial")
    }
}

#[derive(Clone)]
struct LocalNoopConnector {
    tag: Rc<Cell<usize>>,
}

impl Default for LocalNoopConnector {
    fn default() -> Self {
        Self {
            tag: Rc::new(Cell::new(0)),
        }
    }
}

impl ConnectorLocal for LocalNoopConnector {
    type Stream = NoopStream;

    async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
        unreachable!("LocalNoopConnector does not dial")
    }
}

#[derive(Clone, Default)]
struct CountingObserver {
    hits: Arc<AtomicUsize>,
}

impl Observer for CountingObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<Self::Context>) -> (Interest, Self::Observation) {
        unreachable!("builder tests do not begin requests")
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        self.hits.fetch_add(1, Ordering::SeqCst);
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

trait FakeBuilderTestRuntime: RuntimeCompletion + Sized {
    type Connector: Clone + Default;

    fn enter<T>(f: impl FnOnce(&FakeHandle) -> T) -> T;
}

impl FakeBuilderTestRuntime for FakeRuntime {
    type Connector = NoopSendConnector;

    fn enter<T>(f: impl FnOnce(&FakeHandle) -> T) -> T {
        FakeRuntime::enter(f)
    }
}

impl FakeBuilderTestRuntime for FakeLocalRuntime {
    type Connector = LocalNoopConnector;

    fn enter<T>(f: impl FnOnce(&FakeHandle) -> T) -> T {
        FakeLocalRuntime::enter(f)
    }
}

fn build_via_public_api<R, C, O, M>(
    builder: HttpEngineBuilder<R, C, O, M>,
) -> Result<HttpEngine<R, C, O, M>, AioductError>
where
    M: EngineMode<R, C, O>,
{
    builder.build()
}

#[cfg(feature = "tower")]
#[derive(Clone, Default)]
struct PassthroughLayer;

#[cfg(feature = "tower")]
#[derive(Clone)]
struct PassthroughService<S>(S);

#[cfg(feature = "tower")]
impl<S> tower_layer::Layer<S> for PassthroughLayer {
    type Service = PassthroughService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PassthroughService(inner)
    }
}

#[cfg(feature = "tower")]
impl<S> tower_service::Service<crate::connector::ConnectInfo> for PassthroughService<S>
where
    S: tower_service::Service<crate::connector::ConnectInfo>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        unreachable!("PassthroughService is never polled in builder tests")
    }

    fn call(&mut self, _: crate::connector::ConnectInfo) -> Self::Future {
        unreachable!("PassthroughService is never called in builder tests")
    }
}

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol")
))]
struct FailingH3SocketFactory {
    observed_locals: std::sync::Mutex<Vec<SocketAddr>>,
}

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol")
))]
impl FailingH3SocketFactory {
    fn new() -> Self {
        Self {
            observed_locals: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol")
))]
impl crate::H3UdpSocketFactory for FailingH3SocketFactory {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn crate::H3UdpSocket>> {
        self.observed_locals
            .lock()
            .expect("factory mutex")
            .push(local);
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "stub H3 UDP socket bind denied",
        ))
    }

    fn bind_exclusive(&self, _: IpAddr, _: SocketAddr) -> io::Result<Box<dyn crate::H3UdpSocket>> {
        unreachable!("shared-endpoint test never binds exclusive UDP sockets")
    }
}

// ── 1. SendMode Send proof and LocalMode acceptance ──────────────────────────

#[test]
fn builder_and_engine_preserve_send_and_accept_local_modes() {
    fn assert_send<T: Send>(value: &T) -> &T {
        value
    }

    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    let send_builder =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .observer(CountingObserver::default());
    let _ = assert_send(&send_builder);
    let send_engine = send_builder.build().expect("SendMode build");
    let _ = assert_send(&send_engine);
    #[cfg(feature = "tower")]
    assert!(send_engine.inner.tower_connector.is_none());

    let local_connector = LocalNoopConnector::default();
    local_connector.tag.set(42);
    let local_builder =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            local_connector,
        )
        .observer(CountingObserver::default());
    let local_engine = local_builder.build().expect("LocalMode build");
    assert_eq!(local_engine.inner.connector.tag.get(), 42);
    #[cfg(feature = "tower")]
    assert!(local_engine.inner.tower_connector.is_none());

    // Direct `build_inner` works uniformly for both modes as well.
    let send_direct =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .build_inner()
        .expect("SendMode build_inner");
    let _ = assert_send(&send_direct);

    let local_direct =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .build_inner()
        .expect("LocalMode build_inner");
    assert!(local_direct.inner.core.connection_coalescing);
}

// ── 2. Validation and error precedence parity ────────────────────────────────

#[test]
fn build_inner_enforces_validation_and_error_precedence_in_both_modes() {
    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    fn run<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: EngineMode<R, R::Connector, NoopObserver>,
    {
        // Deferred builder_error takes precedence over load-balancing & pool validation.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .user_agent("invalid\r\nagent")
                .client_side_load_balancing(
                    ClientSideLoadBalancingConfig::default().refresh_interval(Duration::ZERO),
                )
                .pool_max_in_flight_requests_per_connection(0)
                .pool_http2_expand_to(0),
        )
        .expect_err("deferred builder_error must fail first");
        assert!(
            matches!(err, AioductError::InvalidHeader(_)),
            "expected InvalidHeader from deferred builder_error, got {err:?}"
        );

        // Invalid HTTP/2 config runs after deferred builder_error and before load-balancing & pool validation.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .http2_keep_alive_timeout(Duration::ZERO)
                .client_side_load_balancing(
                    ClientSideLoadBalancingConfig::default().refresh_interval(Duration::ZERO),
                ),
        )
        .expect_err("invalid HTTP/2 config must fail before load balancing");
        assert!(
            matches!(
                err,
                AioductError::ZeroLimit {
                    field: "http2.keep_alive_timeout"
                }
            ),
            "expected http2.keep_alive_timeout ZeroLimit, got {err:?}"
        );

        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .http2(Http2Config::new().initial_connection_window_size(65_534)),
        )
        .expect_err("connection window below 65,535 must fail");
        assert!(
            matches!(
                err,
                AioductError::InvalidConfig {
                    field: "http2.initial_connection_window_size",
                    ..
                }
            ),
            "expected http2.initial_connection_window_size InvalidConfig, got {err:?}"
        );

        // Client-side load balancing validation runs in build_resolver() before pool limits.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .client_side_load_balancing(
                    ClientSideLoadBalancingConfig::default().refresh_interval(Duration::ZERO),
                )
                .pool_max_in_flight_requests_per_connection(0),
        )
        .expect_err("invalid load balancing config must fail before pool limits");
        assert!(
            matches!(
                err,
                AioductError::ZeroLimit {
                    field: "client_side_load_balancing.refresh_interval"
                }
            ),
            "expected load balancing refresh_interval ZeroLimit before pool limits, got {err:?}"
        );

        // Zero exchange limit runs before pool_http2_expand_to validation.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .pool_max_in_flight_requests_per_connection(0)
                .pool_http2_expand_to(0),
        )
        .expect_err("zero max in-flight requests must fail before pool_http2_expand_to");
        assert!(
            matches!(
                err,
                AioductError::ZeroLimit {
                    field: "pool_max_in_flight_requests_per_connection"
                }
            ),
            "unexpected error: {err:?}"
        );

        // Zero pool_http2_expand_to fails with exact field name.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .pool_http2_expand_to(0),
        )
        .expect_err("zero pool_http2_expand_to must fail");
        assert!(
            matches!(
                err,
                AioductError::ZeroLimit {
                    field: "pool_http2_expand_to"
                }
            ),
            "unexpected error: {err:?}"
        );

        // Final setter value wins: overwriting zero limits with positive values succeeds.
        let engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .pool_max_in_flight_requests_per_connection(0)
                .pool_max_in_flight_requests_per_connection(4)
                .pool_http2_expand_to(0)
                .pool_http2_expand_to(2),
        )
        .expect("overwriting zero pool limits with positive values must succeed");
        assert_eq!(
            engine
                .inner
                .core
                .pool
                .exchange_limit(http::Version::HTTP_2)
                .get(),
            4
        );
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();

    // SendMode unix_socket + client_side_load_balancing is rejected in build_resolver().
    #[cfg(unix)]
    {
        let err = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .unix_socket("/tmp/aioduct-builder-test.sock")
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .build()
        .expect_err("unix socket + load balancing must be unsupported");
        assert!(
            matches!(err, AioductError::Unsupported(ref msg) if msg.contains("Unix socket")),
            "expected Unix socket Unsupported error, got {err:?}"
        );
    }

    // SendMode HTTP/3 validation & precedence.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        // Invalid Http3Config fails in build() with structured Result errors (no panic).
        let err = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .http3_config(crate::Http3Config::new().initial_mtu(1199))
        .build()
        .expect_err("invalid Http3Config must fail in build()");
        assert!(
            matches!(
                err,
                AioductError::InvalidConfig {
                    field: "http3.initial_mtu",
                    ..
                }
            ),
            "expected http3.initial_mtu InvalidConfig, got {err:?}"
        );
        let err = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .http3_config(crate::Http3Config::new().max_idle_timeout(Some(Duration::ZERO)))
        .build()
        .expect_err("zero http3.max_idle_timeout must fail in build()");
        assert!(
            matches!(
                err,
                AioductError::ZeroLimit {
                    field: "http3.max_idle_timeout"
                }
            ),
            "expected http3.max_idle_timeout ZeroLimit, got {err:?}"
        );
        let err = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .http3_config(crate::Http3Config::new().max_idle_timeout(Some(Duration::from_micros(999))))
        .build()
        .expect_err("sub-millisecond http3.max_idle_timeout must fail in build()");
        assert!(
            matches!(
                err,
                AioductError::InvalidConfig {
                    field: "http3.max_idle_timeout",
                    ..
                }
            ),
            "expected http3.max_idle_timeout InvalidConfig, got {err:?}"
        );

        // Deferred builder_error still fails when h3_zero_rtt is enabled.
        let err = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .user_agent("invalid\r\nagent")
        .h3_zero_rtt(true)
        .build()
        .expect_err("deferred builder_error must still fail build");
        assert!(matches!(err, AioductError::InvalidHeader(_)));

        // h3_zero_rtt(true) with Http3Mode::Disabled is a clean no-op.
        let noop_send =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .h3_zero_rtt(true)
            .build()
            .expect("h3_zero_rtt(true) without http3 should be a no-op");
        assert!(noop_send.inner.h3_endpoint.is_none());

        // Enabling h3_zero_rtt alongside Http3Mode::Strict configures 0-RTT on the H3 endpoint,
        // and disabling it clears 0-RTT.
        let enabled_send =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .http3(crate::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .build()
            .expect("http3(Strict) + h3_zero_rtt(true) should succeed");
        assert!(
            enabled_send
                .inner
                .h3_endpoint
                .as_ref()
                .is_some_and(crate::h3_transport::Endpoints::has_zero_rtt)
        );
        let disabled_send =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .http3(crate::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .h3_zero_rtt(false)
            .build()
            .expect("disabling h3_zero_rtt should succeed");
        assert!(
            !disabled_send
                .inner
                .h3_endpoint
                .as_ref()
                .is_some_and(crate::h3_transport::Endpoints::has_zero_rtt)
        );

        // Direct internal invariant: both SendMode and LocalMode build_h3_endpoint
        // reject enabled=true without TLS.
        let err =
            <SendMode as BuildEngineMode<FakeRuntime>>::build_h3_endpoint(super::H3BuildInputs {
                clock: crate::clock::LazyMonoClock::for_runtime::<FakeRuntime>(),
                enabled: true,
                tls: None,
                local_address: None,
                local_port: 0,
                #[cfg(target_os = "linux")]
                interface: None,
                has_max_connections_per_key: false,
                h3_config: None,
                h3_udp_socket_factory: None,
                h3_zero_rtt: false,
            });
        assert!(
            matches!(
                err,
                Err(AioductError::Tls(
                    crate::tls::TlsError::ConnectorNotConfigured
                ))
            ),
            "expected TlsError::ConnectorNotConfigured for SendMode"
        );
        let local_err = <LocalMode as BuildEngineMode<FakeLocalRuntime>>::build_h3_endpoint(
            super::H3BuildInputs {
                clock: crate::clock::LazyMonoClock::for_runtime::<FakeLocalRuntime>(),
                enabled: true,
                tls: None,
                local_address: None,
                local_port: 0,
                #[cfg(target_os = "linux")]
                interface: None,
                has_max_connections_per_key: false,
                h3_config: None,
                h3_udp_socket_factory: None,
                h3_zero_rtt: false,
            },
        );
        assert!(
            matches!(
                local_err,
                Err(AioductError::Tls(
                    crate::tls::TlsError::ConnectorNotConfigured
                ))
            ),
            "expected TlsError::ConnectorNotConfigured for LocalMode"
        );

        // Fixed non-zero http3_local_port is incompatible with finite per-key caps
        // (exclusive per-connection UDP sockets), while port 0 remains allowed.
        for mode_err in [
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .pool_max_connections_per_key(2)
            .http3(crate::Http3Mode::Strict)
            .http3_local_port(45_000)
            .build()
            .expect_err("SendMode finite cap + fixed http3_local_port must fail"),
            HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
                LocalNoopConnector::default(),
            )
            .pool_max_connections_per_key(2)
            .http3(crate::Http3Mode::Strict)
            .http3_local_port(45_000)
            .build()
            .expect_err("LocalMode finite cap + fixed http3_local_port must fail"),
        ] {
            assert!(
                matches!(
                    mode_err,
                    AioductError::InvalidConfig {
                        field: "http3_local_port",
                        ..
                    }
                ),
                "expected InvalidConfig for http3_local_port, got {mode_err:?}"
            );
        }
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .pool_max_connections_per_key(2)
        .http3(crate::Http3Mode::Strict)
        .http3_local_port(0)
        .build()
        .expect("http3_local_port(0) with finite cap must succeed");

        // Zero initial_congestion_window fails build() eagerly via Http3Config::validate.
        let zero_iw_err =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .http3(crate::Http3Mode::Strict)
            .http3_config(crate::Http3Config::new().initial_congestion_window(0))
            .build()
            .expect_err("initial_congestion_window(0) must fail build()");
        assert!(matches!(
            zero_iw_err,
            AioductError::ZeroLimit {
                field: "http3.initial_congestion_window"
            }
        ));

        // LocalMode parity: h3_zero_rtt(true) without http3 is a no-op, and with
        // Http3Mode::Strict enables 0-RTT on the local H3 endpoint.
        let local_noop = HttpEngineBuilder::<
            FakeLocalRuntime,
            LocalNoopConnector,
            NoopObserver,
            LocalMode,
        >::new(LocalNoopConnector::default())
        .h3_zero_rtt(true)
        .build()
        .expect("LocalMode h3_zero_rtt(true) without http3 should be a no-op");
        assert!(local_noop.inner.h3_endpoint.is_none());

        let local_enabled = HttpEngineBuilder::<
            FakeLocalRuntime,
            LocalNoopConnector,
            NoopObserver,
            LocalMode,
        >::new(LocalNoopConnector::default())
        .http3(crate::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .build()
        .expect("LocalMode http3(Strict) + h3_zero_rtt(true) should succeed");
        assert!(
            local_enabled
                .inner
                .h3_endpoint
                .as_ref()
                .is_some_and(crate::h3_transport::LocalEndpoints::has_zero_rtt)
        );
    }
}

// ── 3. Mode-specific invariants (coalescing, unix_socket, HTTP/3) ───────────

#[test]
fn build_inner_enforces_mode_invariants_for_coalescing_unix_socket_and_h3() {
    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    // SendMode: connection_coalescing defaults to true and can be toggled to false.
    let send_default =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .build()
        .expect("send default build");
    assert!(send_default.inner.core.connection_coalescing);
    #[cfg(unix)]
    assert!(send_default.inner.core.unix_socket.is_none());

    let send_custom =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .connection_coalescing(false);
    #[cfg(unix)]
    let send_custom = send_custom.unix_socket("/tmp/aioduct-send-mode.sock");
    let send_custom = send_custom.build().expect("send custom build");
    assert!(!send_custom.inner.core.connection_coalescing);
    #[cfg(unix)]
    assert_eq!(
        send_custom.inner.core.unix_socket,
        Some(PathBuf::from("/tmp/aioduct-send-mode.sock"))
    );

    // SendMode HTTP/3 wiring across poll runtimes (Tokio and smol).
    #[cfg(all(
        feature = "http3",
        feature = "rustls",
        any(feature = "tokio", feature = "smol")
    ))]
    {
        fn check_h3_wiring<R: crate::runtime::RuntimePoll>() {
            let tls = crate::tls::RustlsConnector::with_webpki_roots();

            // Shared HTTP/3 endpoint builds cleanly outside any active runtime
            // (eager OS UDP bind + lazy reactor attachment on first dial).
            let h3_shared = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .tls(tls.clone())
            .http3(crate::Http3Mode::Strict)
            .http3_config(crate::http3::Http3Config::new().stream_receive_window(64 * 1024))
            .build()
            .expect("shared http3 build outside runtime");
            assert!(h3_shared.inner.h3_endpoint.is_some());
            assert_eq!(h3_shared.inner.core.h3_mode, crate::Http3Mode::Strict);

            // Http3Mode::Strict with custom Http3Config + finite pool (no OS UDP bind).
            let h3_preferred =
                HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                    NoopSendConnector,
                )
                .tls(tls.clone())
                .pool_max_connections_per_key(1)
                .http3(crate::Http3Mode::Strict)
                .http3_config(crate::http3::Http3Config::new().stream_receive_window(64 * 1024))
                .build()
                .expect("http3 build with finite pool");
            assert!(h3_preferred.inner.h3_endpoint.is_some());
            assert_eq!(h3_preferred.inner.core.h3_mode, crate::Http3Mode::Strict);

            // Http3Mode::Strict, Prefer, and AltSvc work without explicit .tls(...),
            // defaulting to WebPKI roots or TLS builder modifiers at build().
            let h3_default_tls =
                HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                    NoopSendConnector,
                )
                .pool_max_connections_per_key(1)
                .http3(crate::Http3Mode::Strict)
                .min_tls_version(crate::tls::TlsVersion::Tls1_3)
                .build()
                .expect("http3(Strict) with default WebPKI TLS + min_tls_version");
            assert!(h3_default_tls.inner.h3_endpoint.is_some());
            assert_eq!(h3_default_tls.inner.core.h3_mode, crate::Http3Mode::Strict);

            let alt_svc_default_tls =
                HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                    NoopSendConnector,
                )
                .pool_max_connections_per_key(1)
                .http3(crate::Http3Mode::AltSvc)
                .build()
                .expect("http3(AltSvc) with default WebPKI TLS");
            assert!(alt_svc_default_tls.inner.h3_endpoint.is_some());
            assert_eq!(
                alt_svc_default_tls.inner.core.h3_mode,
                crate::Http3Mode::AltSvc
            );

            let prefer_default_tls =
                HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                    NoopSendConnector,
                )
                .pool_max_connections_per_key(1)
                .http3(crate::Http3Mode::Prefer)
                .build()
                .expect("http3(Prefer) with default WebPKI TLS");
            assert!(prefer_default_tls.inner.h3_endpoint.is_some());
            assert_eq!(
                prefer_default_tls.inner.core.h3_mode,
                crate::Http3Mode::Prefer
            );

            // Http3Mode::Disabled clears any prior HTTP/3 mode and omits the endpoint.
            let h3_off = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .tls(tls.clone())
            .http3(crate::Http3Mode::Strict)
            .http3(crate::Http3Mode::Disabled)
            .build()
            .expect("http3(Disabled) build");
            assert!(h3_off.inner.h3_endpoint.is_none());
            assert_eq!(h3_off.inner.core.h3_mode, crate::Http3Mode::Disabled);

            // Shared endpoint path exercises h3_udp_socket_factory + http3_local_port
            // and propagates Endpoints::new_with / M::build_h3_endpoint errors out of
            // build_inner even outside any active async runtime.
            let factory = Arc::new(FailingH3SocketFactory::new());
            let factory_ref = Arc::clone(&factory);
            let err = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .tls(tls)
            .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .http3_local_port(45_123)
            .h3_udp_socket_factory(factory_ref)
            .http3(crate::Http3Mode::Strict)
            .build()
            .expect_err("failing H3 UDP socket factory must propagate error");
            assert!(
                matches!(err, AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied Io error from custom H3 socket factory, got {err:?}"
            );
            assert_eq!(
                *factory.observed_locals.lock().expect("factory mutex"),
                vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45_123)]
            );
        }

        #[cfg(feature = "tokio")]
        {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "Tokio H3 builder test must run outside any Tokio runtime"
            );
            check_h3_wiring::<crate::runtime::TokioRuntime>();
            let tokio_h3 = crate::TokioClient::with_http3()
                .expect("TokioClient::with_http3 must succeed outside Tokio runtime");
            assert!(tokio_h3.inner.h3_endpoint.is_some());
            assert_eq!(tokio_h3.inner.core.h3_mode, crate::Http3Mode::Strict);
            let tokio_alt = crate::TokioClient::with_alt_svc_h3()
                .expect("TokioClient::with_alt_svc_h3 must succeed outside Tokio runtime");
            assert!(tokio_alt.inner.h3_endpoint.is_some());
            assert_eq!(tokio_alt.inner.core.h3_mode, crate::Http3Mode::AltSvc);
        }

        #[cfg(feature = "smol")]
        check_h3_wiring::<crate::runtime::SmolRuntime>();

        #[cfg(feature = "compio")]
        {
            let tls = crate::tls::RustlsConnector::with_webpki_roots();

            // Shared CompioClient HTTP/3 builds outside any active Compio runtime
            // (eager std UDP bind + lazy compio attach on first dial).
            let compio_shared = crate::CompioClient::builder()
                .tls(tls.clone())
                .http3(crate::Http3Mode::Strict)
                .http3_config(crate::http3::Http3Config::new().stream_receive_window(64 * 1024))
                .build()
                .expect("shared CompioClient http3 build outside compio runtime");
            assert!(compio_shared.inner.h3_endpoint.is_some());
            assert_eq!(compio_shared.inner.core.h3_mode, crate::Http3Mode::Strict);
            assert!(compio_shared.inner.core.connection_coalescing);

            // Exclusive CompioClient AltSvc build and convenience constructors.
            let compio_alt = crate::CompioClient::builder()
                .pool_max_connections_per_key(1)
                .http3(crate::Http3Mode::AltSvc)
                .build()
                .expect("CompioClient AltSvc build");
            assert!(compio_alt.inner.h3_endpoint.is_some());
            assert_eq!(compio_alt.inner.core.h3_mode, crate::Http3Mode::AltSvc);

            let compio_convenience =
                crate::CompioClient::with_http3().expect("CompioClient::with_http3");
            assert!(compio_convenience.inner.h3_endpoint.is_some());
            assert_eq!(
                compio_convenience.inner.core.h3_mode,
                crate::Http3Mode::Strict
            );

            let compio_alt_convenience =
                crate::CompioClient::with_alt_svc_h3().expect("CompioClient::with_alt_svc_h3");
            assert!(compio_alt_convenience.inner.h3_endpoint.is_some());
            assert_eq!(
                compio_alt_convenience.inner.core.h3_mode,
                crate::Http3Mode::AltSvc
            );

            // Custom H3UdpSocketFactory propagates bind errors and receives http3_local_port
            // out of CompioClient::builder().build().
            let factory = Arc::new(FailingH3SocketFactory::new());
            let factory_ref: Arc<dyn crate::H3UdpSocketFactory> =
                Arc::clone(&factory) as Arc<dyn crate::H3UdpSocketFactory>;
            let err = crate::CompioClient::builder()
                .tls(tls)
                .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .http3_local_port(45_124)
                .h3_udp_socket_factory(factory_ref)
                .http3(crate::Http3Mode::Strict)
                .build()
                .expect_err("failing H3 UDP socket factory must propagate error on LocalMode");
            assert!(
                matches!(err, AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied Io error from custom H3 socket factory on LocalMode, got {err:?}"
            );
            assert_eq!(
                *factory.observed_locals.lock().expect("factory mutex"),
                vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45_124)]
            );
        }
    }

    // LocalMode: connection_coalescing defaults to true and can be toggled to
    // false via the unified builder API, while unix_socket is still normalized
    // to None (before build_resolver so load balancing still succeeds), and
    // HTTP/3 settings are preserved.
    let local_builder =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default());
    assert!(
        local_builder.inner.connection_coalescing,
        "LocalMode builder defaults connection_coalescing to true"
    );
    #[cfg(unix)]
    let local_builder = {
        let mut builder = local_builder;
        builder.inner.unix_socket = Some(PathBuf::from("/tmp/should-be-cleared.sock"));
        builder
    };
    #[cfg(all(feature = "http3", feature = "rustls"))]
    let local_builder = local_builder
        .pool_max_connections_per_key(1)
        .http3(crate::Http3Mode::Strict);
    let local_engine = local_builder
        .build()
        .expect("LocalMode must normalize unix_socket before resolver validation");
    assert!(local_engine.inner.core.connection_coalescing);
    assert!(local_engine.inner.core.client_side_load_balancing);
    assert!(local_engine.inner.discovery.is_some());
    #[cfg(unix)]
    assert!(local_engine.inner.core.unix_socket.is_none());
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        assert!(local_engine.inner.h3_endpoint.is_some());
        assert_eq!(local_engine.inner.core.h3_mode, crate::Http3Mode::Strict);
    }

    let local_no_coalescing =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .connection_coalescing(false)
        .build()
        .expect("LocalMode connection_coalescing(false) build");
    assert!(!local_no_coalescing.inner.core.connection_coalescing);
}

// ── 4. Shared core assembly, reuse pool config & virtual clock binding ───────

#[test]
fn build_inner_assembles_shared_core_and_binds_virtual_clocks_in_both_modes() {
    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    fn run<R, M>(
        configure_mode_extras: impl FnOnce(
            HttpEngineBuilder<R, R::Connector, CountingObserver, M>,
        )
            -> HttpEngineBuilder<R, R::Connector, CountingObserver, M>,
    ) where
        R: FakeBuilderTestRuntime,
        M: EngineMode<R, R::Connector, CountingObserver>,
    {
        R::enter(|rt| {
            let observer = CountingObserver::default();
            observer.hits.store(7, Ordering::SeqCst);

            let mut custom_default_headers = HeaderMap::new();
            custom_default_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("12"));

            let base_builder =
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                    .base_url("https://api.example.test/v1/")
                    .expect("valid base_url")
                    .address_family(AddressFamily::Ipv4Only)
                    .redirect_policy(RedirectPolicy::limited(3))
                    .timeout(Duration::from_secs(15))
                    .connect_timeout(Duration::from_secs(4))
                    .read_timeout(Duration::from_secs(6))
                    .write_timeout(Duration::from_secs(8))
                    .tcp_keepalive(Duration::from_secs(30))
                    .tcp_keepalive_interval(Duration::from_secs(5))
                    .tcp_keepalive_retries(3)
                    .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    .https_only(true)
                    .referer(true)
                    .no_connection_reuse()
                    .tcp_fast_open(true)
                    .no_decompression()
                    .default_headers(custom_default_headers)
                    .retry(RetryConfig::default())
                    .cookie_jar(CookieJar::new())
                    .proxy_settings(ProxySettings::all(
                        ProxyConfig::http("http://127.0.0.1:8080").expect("proxy"),
                    ))
                    .proxy_chain(ProxyChain::new(vec![
                        ProxyConfig::http("http://127.0.0.1:8081").expect("chain proxy"),
                    ]))
                    .auto_tune(AutoTuneConfig::default())
                    .http2(Http2Config::default())
                    .netrc(Netrc::parse(""))
                    .rate_limiter(
                        RateLimiter::for_runtime::<R>(10, Duration::from_secs(1))
                            .expect("valid rate limiter"),
                    )
                    .max_download_speed(1024)
                    .digest_auth("user", "pass")
                    .automatic_content_digest(true)
                    .sensitive_header(HeaderName::from_static("x-secret"))
                    .cache(HttpCache::for_runtime::<R>())
                    .hsts(HstsStore::for_runtime::<R>())
                    .h2c_probe_ttl(Duration::from_secs(5));
            #[cfg(target_os = "linux")]
            let base_builder = base_builder.interface("lo");
            let base_builder = base_builder.observer(observer);

            let engine = configure_mode_extras(base_builder)
                .build()
                .expect("configured engine build");

            assert_eq!(
                engine.inner.core.base_url.as_ref().map(url::Url::as_str),
                Some("https://api.example.test/v1/")
            );
            assert_eq!(engine.inner.core.address_family, AddressFamily::Ipv4Only);
            assert_eq!(
                format!("{:?}", engine.inner.core.redirect_policy),
                "RedirectPolicy::Limited(3)"
            );
            assert_eq!(engine.inner.core.timeout, Some(Duration::from_secs(15)));
            assert_eq!(
                engine.inner.core.connect_timeout,
                Some(Duration::from_secs(4))
            );
            assert_eq!(engine.inner.core.read_timeout, Some(Duration::from_secs(6)));
            assert_eq!(
                engine.inner.core.write_timeout,
                Some(Duration::from_secs(8))
            );
            assert_eq!(
                engine.inner.core.tcp_keepalive,
                Some(Duration::from_secs(30))
            );
            assert_eq!(
                engine.inner.core.tcp_keepalive_interval,
                Some(Duration::from_secs(5))
            );
            assert_eq!(engine.inner.core.tcp_keepalive_retries, Some(3));
            assert_eq!(
                engine.inner.core.local_address,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
            );
            #[cfg(target_os = "linux")]
            assert_eq!(engine.inner.core.interface.as_deref(), Some("lo"));
            assert!(engine.inner.core.https_only);
            assert!(engine.inner.core.referer);
            assert!(engine.inner.core.no_connection_reuse);
            assert_eq!(engine.inner.core.pool.idle_timeout(), Duration::ZERO);
            assert_eq!(engine.inner.core.pool.max_lifetime(), None);
            assert!(engine.inner.core.tcp_fast_open);
            assert!(engine.inner.core.accept_encoding_header.is_none());
            assert!(engine.inner.core.default_headers_has_framing);
            assert_eq!(
                engine.inner.core.default_headers.get(CONTENT_LENGTH),
                Some(&HeaderValue::from_static("12"))
            );
            assert!(engine.inner.core.default_headers.get(USER_AGENT).is_some());
            assert_eq!(
                engine
                    .inner
                    .core
                    .default_headers_for(false)
                    .get(CONTENT_LENGTH),
                Some(&HeaderValue::from_static("12"))
            );
            assert!(
                engine
                    .inner
                    .core
                    .default_headers_for(false)
                    .get(ACCEPT_ENCODING)
                    .is_none()
            );
            assert!(engine.inner.core.retry.is_some());
            assert!(engine.inner.core.cookie_jar.is_some());
            assert!(engine.inner.core.proxy.is_some());
            assert!(engine.inner.core.proxy_chain.is_some());
            assert!(engine.inner.core.auto_tune.is_some());
            assert!(engine.inner.core.http2.is_some());
            assert!(engine.inner.core.netrc.is_some());
            assert!(engine.inner.core.rate_limiter.is_some());
            assert!(engine.inner.core.bandwidth_limiter.is_some());
            assert!(engine.inner.core.digest_auth.is_some());
            assert!(engine.inner.core.message_signature.is_some());
            assert!(engine.inner.core.automatic_content_digest);
            assert!(
                engine
                    .inner
                    .core
                    .sensitive_headers
                    .contains(&HeaderName::from_static("x-secret"))
            );
            assert_eq!(engine.observer.hits.load(Ordering::SeqCst), 7);
            let _ = engine.observer.begin_connection();
            assert_eq!(engine.observer.hits.load(Ordering::SeqCst), 8);
            #[cfg(feature = "tower")]
            assert!(engine.inner.tower_connector.is_some());

            // Verify virtual clock binding across cache, HSTS, h2c probe cache, and Alt-Svc cache.
            let cache = engine.cache().expect("cache present");
            assert!(!cache.is_system_clock());
            let t0 = cache.now();
            let cache_uri: Uri = "https://example.test/clock-check".parse().expect("uri");
            let mut cache_headers = HeaderMap::new();
            cache_headers.insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("max-age=5"),
            );
            let _stored = engine.inner.core.store_cached_response::<M>(
                crate::client::ResponseProcessing {
                    method: http::Method::GET,
                    uri: cache_uri.clone(),
                    request_headers: HeaderMap::new(),
                    cache_receipt: Some(crate::cache::CacheReceipt {
                        request_at: t0,
                        received_at: t0,
                        received_wall: engine.inner.core.wall_now_unix(),
                    }),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                },
                http::StatusCode::OK,
                &cache_headers,
                bytes::Bytes::from_static(b"cached"),
                None,
            );
            let mut cache_lookup_headers = HeaderMap::new();
            assert!(matches!(
                engine
                    .inner
                    .core
                    .cache_lookup::<M>(&http::Method::GET, &cache_uri, &mut cache_lookup_headers)
                    .0,
                crate::client::request_flow::CacheLookupOutcome::Fresh(_)
            ));

            let hsts = engine.hsts().expect("hsts present");
            assert!(!hsts.is_system_clock());
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=5"),
            );
            hsts.store_from_response("example.test", &hsts_headers);
            assert!(hsts.should_upgrade("example.test"));

            let endpoint = H2cProbeKey::new(
                Scheme::HTTP,
                Authority::from_static("example.test"),
                ProxyRoute::Direct,
                None,
            )
            .endpoint(SocketAddr::from(([127, 0, 0, 1], 80)));
            match engine
                .inner
                .core
                .h2c_probe_cache
                .begin_endpoint_probe(endpoint.clone())
            {
                H2cProbeAction::Probe(token) => {
                    engine
                        .inner
                        .core
                        .h2c_probe_cache
                        .confirm_h2c_endpoint(*token);
                }
                _ => panic!("expected H2cProbeAction::Probe"),
            }
            assert_eq!(
                engine.inner.core.h2c_probe_cache.lookup_endpoint(&endpoint),
                Some(true)
            );

            #[cfg(all(feature = "http3", feature = "rustls"))]
            let alt_origin =
                PoolOrigin::new(Scheme::HTTPS, &Authority::from_static("example.test"));
            #[cfg(all(feature = "http3", feature = "rustls"))]
            {
                let mut entries = std::collections::VecDeque::new();
                entries.push_back(crate::alt_svc::AltSvcEntry {
                    protocol: http::Version::HTTP_3,
                    host: None,
                    port: 443,
                    max_age: Duration::from_secs(5),
                    recorded_at: engine.inner.core.alt_svc_cache.now(),
                });
                engine
                    .inner
                    .core
                    .alt_svc_cache
                    .insert(alt_origin.clone(), entries);
                assert_eq!(
                    engine.inner.core.alt_svc_cache.lookup_h3(&alt_origin),
                    Some((None, 443))
                );
            }

            rt.advance(Duration::from_secs(6));

            assert_eq!(
                engine
                    .cache()
                    .expect("cache present")
                    .now()
                    .saturating_duration_since(t0),
                Duration::from_secs(6)
            );
            let mut expired_lookup_headers = HeaderMap::new();
            assert!(matches!(
                engine
                    .inner
                    .core
                    .cache_lookup::<M>(&http::Method::GET, &cache_uri, &mut expired_lookup_headers)
                    .0,
                crate::client::request_flow::CacheLookupOutcome::Miss
            ));
            assert!(
                !hsts.should_upgrade("example.test"),
                "HSTS entry must expire on bound runtime virtual clock"
            );
            assert_eq!(
                engine.inner.core.h2c_probe_cache.lookup_endpoint(&endpoint),
                None,
                "h2c probe entry must expire on bound runtime virtual clock"
            );
            #[cfg(all(feature = "http3", feature = "rustls"))]
            assert_eq!(
                engine.inner.core.alt_svc_cache.lookup_h3(&alt_origin),
                None,
                "Alt-Svc entry must expire on bound runtime virtual clock"
            );

            // Reuse-enabled pool configuration (pool_max_lifetime, pool_idle_timeout,
            // non-zero exchange limit, and default 300s h2c_probe_cache clock binding).
            let reuse_engine =
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                    .pool_idle_timeout(Duration::from_secs(45))
                    .pool_max_lifetime(Duration::from_secs(120))
                    .pool_max_idle_connections_per_key(4)
                    .pool_max_in_flight_requests_per_connection(6)
                    .observer(CountingObserver::default())
                    .build()
                    .expect("reuse-enabled engine build");
            assert!(!reuse_engine.inner.core.no_connection_reuse);
            assert!(!reuse_engine.inner.core.default_headers_has_framing);
            assert_eq!(
                reuse_engine.inner.core.pool.idle_timeout(),
                Duration::from_secs(45)
            );
            assert_eq!(
                reuse_engine.inner.core.pool.max_lifetime(),
                Some(Duration::from_secs(120))
            );
            assert_eq!(
                reuse_engine
                    .inner
                    .core
                    .pool
                    .exchange_limit(http::Version::HTTP_2)
                    .get(),
                6
            );

            // Default h2c_probe_ttl (None -> 300s) binds to R::now.
            let default_probe_ep = H2cProbeKey::new(
                Scheme::HTTP,
                Authority::from_static("default-ttl.test"),
                ProxyRoute::Direct,
                None,
            )
            .endpoint(SocketAddr::from(([127, 0, 0, 1], 80)));
            match reuse_engine
                .inner
                .core
                .h2c_probe_cache
                .begin_endpoint_probe(default_probe_ep.clone())
            {
                H2cProbeAction::Probe(token) => {
                    reuse_engine
                        .inner
                        .core
                        .h2c_probe_cache
                        .confirm_h2c_endpoint(*token);
                }
                _ => panic!("expected H2cProbeAction::Probe"),
            }
            rt.advance(Duration::from_secs(299));
            assert_eq!(
                reuse_engine
                    .inner
                    .core
                    .h2c_probe_cache
                    .lookup_endpoint(&default_probe_ep),
                Some(true)
            );
            rt.advance(Duration::from_secs(2));
            assert_eq!(
                reuse_engine
                    .inner
                    .core
                    .h2c_probe_cache
                    .lookup_endpoint(&default_probe_ep),
                None
            );
        });
    }

    run::<FakeRuntime, SendMode>(|builder| {
        let config = MessageSignatureConfig::new("sig1").expect("valid label");
        let builder = builder.message_signature_async(config, |_base| async { Ok(vec![1, 2, 3]) });
        #[cfg(feature = "tower")]
        {
            builder.connector_layer(PassthroughLayer)
        }
        #[cfg(not(feature = "tower"))]
        {
            builder
        }
    });

    run::<FakeLocalRuntime, LocalMode>(|builder| {
        let config = MessageSignatureConfig::new("sig1").expect("valid label");
        let builder = builder.message_signature_async(config, |_base| {
            let local_only = Rc::new(Cell::new(1usize));
            async move { Ok(vec![local_only.get() as u8]) }
        });
        #[cfg(feature = "tower")]
        {
            builder.connector_layer(PassthroughLayer)
        }
        #[cfg(not(feature = "tower"))]
        {
            builder
        }
    });
}

// ── 5. Pool reaper wiring parity on contention ───────────────────────────────

#[test]
fn build_inner_wires_mode_pool_reaper_on_contention_in_both_modes() {
    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    fn run<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: EngineMode<R, R::Connector, NoopObserver>,
    {
        let engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .pool_max_connections_per_key(1)
                .pool_connection_wait_timeout(Duration::from_secs(5)),
        )
        .expect("pool wait builder");

        let key = PoolKey::with_hint(
            Scheme::HTTP,
            Authority::from_static("reaper.test"),
            ProtocolHint::Http1,
        );

        R::enter(|rt| {
            assert_eq!(rt.spawned_count(), 0);
            assert_eq!(engine.pool_stats().waiters, 0);
            assert!(!engine.inner.core.pool.is_reaper_spawned());

            // Hold the single physical slot.
            let mut deadline1 =
                AttemptTimeouts::with_clock(engine.inner.core.pool.clock(), None, None)
                    .start_connection();
            let mut first = pin!(engine.inner.core.pool.acquire_fresh_dial::<R>(
                &key,
                &mut deadline1,
                None
            ));
            let Poll::Ready(Ok(_held)) = rt.poll_until_stalled(first.as_mut()) else {
                panic!("expected immediate first reservation");
            };
            assert_eq!(rt.spawned_count(), 0);
            assert!(!engine.inner.core.pool.is_reaper_spawned());

            // Second waiter contends on the finite slot and triggers M::start_reaper().
            let mut deadline2 =
                AttemptTimeouts::with_clock(engine.inner.core.pool.clock(), None, None)
                    .start_connection();
            let mut waiter = pin!(engine.inner.core.pool.acquire_fresh_dial::<R>(
                &key,
                &mut deadline2,
                None
            ));
            assert!(matches!(
                rt.poll_until_stalled(waiter.as_mut()),
                Poll::Pending
            ));
            assert!(
                engine.inner.core.pool.is_reaper_spawned(),
                "contended pool wait must spawn the mode-specific reaper"
            );
            assert_eq!(rt.spawned_count(), 1);
            assert_eq!(engine.pool_stats().waiters, 1);

            // Negative control: before wait_timeout elapses, waiter stays queued.
            rt.advance(Duration::from_secs(4));
            rt.run_until_stalled();
            assert_eq!(engine.pool_stats().waiters, 1);

            // Advancing past pool_wait_timeout lets the spawned reaper itself sweep
            // and evict the waiter BEFORE `waiter` is polled again.
            rt.advance(Duration::from_secs(2));
            rt.run_until_stalled();
            assert_eq!(
                engine.pool_stats().waiters,
                0,
                "spawned mode reaper must expire the queued waiter before re-polling"
            );

            assert!(matches!(
                rt.poll_until_stalled(waiter.as_mut()),
                Poll::Ready(Err(AioductError::PoolWaitTimeout))
            ));
        });
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

// ── 6. Endpoint discovery plan driver and static/default resolver wiring ─────

#[test]
fn build_inner_wires_endpoint_discovery_and_static_resolver_in_both_modes() {
    #[cfg(feature = "rustls")]
    crate::tls::install_default_crypto_provider();

    struct StaticFallbackResolver(SocketAddr);

    impl Resolve for StaticFallbackResolver {
        fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
            let addr = self.0;
            ResolvePlan::from_future(async move { Ok(vec![addr]) })
        }
    }

    let override_addr: SocketAddr = "127.0.0.1:8081".parse().expect("valid addr");
    let fallback_addr: SocketAddr = "127.0.0.1:8082".parse().expect("valid addr");

    fn check_resolver_and_plan<R, M>(override_addr: SocketAddr, fallback_addr: SocketAddr)
    where
        R: FakeBuilderTestRuntime,
        M: BuildEngineMode<R> + EngineMode<R, R::Connector, NoopObserver>,
    {
        // Without client_side_load_balancing: discovery is None, flag is false, and
        // default reuse pool settings (90s idle timeout, no max lifetime) apply.
        let plain = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default()),
        )
        .expect("plain build");
        assert!(!plain.inner.core.client_side_load_balancing);
        assert!(plain.inner.discovery.is_none());
        assert_eq!(
            plain.inner.core.pool.idle_timeout(),
            Duration::from_secs(90)
        );
        assert_eq!(plain.inner.core.pool.max_lifetime(), None);

        // With client_side_load_balancing + static resolve + fallback resolver:
        let engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .resolver(StaticFallbackResolver(fallback_addr))
                .resolve("override.test", override_addr)
                .client_side_load_balancing(ClientSideLoadBalancingConfig::default()),
        )
        .expect("discovery build");

        assert!(engine.inner.core.client_side_load_balancing);
        assert!(engine.inner.discovery.is_some());
        let resolver = engine
            .inner
            .core
            .resolver
            .as_ref()
            .expect("resolver present");

        R::enter(|rt| {
            // Static override takes precedence over fallback in resolve().
            let mut override_fut = pin!(
                resolver
                    .resolve(ResolveRequest::new("override.test", 80))
                    .drive::<R>()
            );
            let resolved = match rt.poll_until_stalled(override_fut.as_mut()) {
                Poll::Ready(Ok(addrs)) => addrs,
                other => panic!("expected static override resolution, got {other:?}"),
            };
            assert_eq!(resolved, vec![override_addr]);

            // Unmatched host delegates to fallback resolver.
            let mut fallback_fut = pin!(
                resolver
                    .resolve(ResolveRequest::new("fallback.test", 80))
                    .drive::<R>()
            );
            let resolved = match rt.poll_until_stalled(fallback_fut.as_mut()) {
                Poll::Ready(Ok(addrs)) => addrs,
                other => panic!("expected fallback resolution, got {other:?}"),
            };
            assert_eq!(resolved, vec![fallback_addr]);

            // M::drive_endpoint_plan drives an EndpointPlan into M::DiscoveryAnswers.
            let plan = resolver.resolve_endpoints(EndpointQuery {
                host: "override.test".to_owned(),
                port: 80,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Initial,
                timeout: None,
            });
            let mut answers = M::drive_endpoint_plan(plan);
            let mut next = pin!(answers.next());
            let answer = match rt.poll_until_stalled(next.as_mut()) {
                Poll::Ready(Some(Ok(answer))) => answer,
                other => panic!("expected EndpointAnswer from drive_endpoint_plan, got {other:?}"),
            };
            match answer.outcome {
                EndpointOutcome::Addresses(addrs) => assert_eq!(addrs, vec![override_addr]),
                other => panic!("expected EndpointOutcome::Addresses, got {other:?}"),
            }
        });
    }

    check_resolver_and_plan::<FakeRuntime, SendMode>(override_addr, fallback_addr);
    check_resolver_and_plan::<FakeLocalRuntime, LocalMode>(override_addr, fallback_addr);

    // End-to-end verification that build_inner wired `M::drive_endpoint_plan` into
    // `engine.discovery` in both SendMode and LocalMode via `engine.discover(...)`.
    let uri = Uri::from_static("http://override.test/");

    let send_engine =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .resolve("override.test", override_addr)
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .build()
        .expect("send discovery engine");
    FakeRuntime::enter(|rt| {
        let mut fut = pin!(
            send_engine
                .inner
                .discover(&uri, crate::client::DispatchDeadline::none())
        );
        let Poll::Ready(Ok(Some(activity))) = rt.poll_until_stalled(fut.as_mut()) else {
            panic!("expected Some(Activity) from send discovery");
        };
        let discovered: Vec<SocketAddr> =
            activity.with_members(|members| members.map(|member| member.address).collect());
        assert_eq!(discovered, vec![override_addr]);
    });

    let local_engine =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .resolve("override.test", override_addr)
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .build()
        .expect("local discovery engine");
    FakeLocalRuntime::enter(|rt| {
        let mut fut = pin!(
            local_engine
                .inner
                .discover(&uri, crate::client::DispatchDeadline::none())
        );
        let Poll::Ready(Ok(Some(activity))) = rt.poll_until_stalled(fut.as_mut()) else {
            panic!("expected Some(Activity) from local discovery");
        };
        let discovered: Vec<SocketAddr> =
            activity.with_members(|members| members.map(|member| member.address).collect());
        assert_eq!(discovered, vec![override_addr]);
    });
}

#[test]
fn custom_runtime_supplies_the_default_and_static_fallback() {
    struct CustomRuntime;

    impl RuntimeCompletion for CustomRuntime {
        type Mode = SendMode;
        type Sleep = <FakeRuntime as RuntimeCompletion>::Sleep;

        fn now() -> Instant {
            FakeRuntime::now()
        }

        fn system_time() -> std::time::SystemTime {
            FakeRuntime::system_time()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            FakeRuntime::sleep(duration)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            FakeRuntime::sleep_until(deadline)
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            FakeRuntime::block_on(future)
        }

        fn default_resolver() -> Option<Arc<dyn Resolve>> {
            let mut resolver = StaticResolver::new(None);
            resolver.add(
                "runtime.test".into(),
                vec!["127.0.0.1:81".parse().expect("valid addr")],
            );
            Some(Arc::new(resolver))
        }
    }

    FakeRuntime::enter(|rt| {
        let builder = HttpEngineBuilder::<CustomRuntime, ()>::new;
        for mut config in [
            builder(()),
            builder(()).resolve("other.test", "127.0.0.1:82".parse().expect("valid addr")),
        ] {
            let resolver = config
                .inner
                .build_resolver()
                .expect("build_resolver")
                .expect("default resolver present");
            let mut fut = pin!(
                resolver
                    .resolve(ResolveRequest::new("runtime.test", 80))
                    .drive::<CustomRuntime>()
            );
            let addresses = match rt.poll_until_stalled(fut.as_mut()) {
                Poll::Ready(Ok(addrs)) => addrs,
                other => panic!("expected runtime default resolver address, got {other:?}"),
            };
            assert_eq!(addresses[0].port(), 81);
        }
    });
}

// ── 7. TLS configuration parity across modes ─────────────────────────────────

#[cfg(feature = "rustls")]
#[test]
fn build_inner_configures_tls_variants_and_errors_in_both_modes() {
    crate::tls::install_default_crypto_provider();

    fn run<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: EngineMode<R, R::Connector, NoopObserver>,
    {
        // Default builder builds webpki TLS with SNI enabled.
        let default_engine =
            build_via_public_api(HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(
                R::Connector::default(),
            ))
            .expect("default tls build");
        let default_tls = default_engine.inner.core.tls.as_ref().expect("default tls");
        assert!(default_tls.config().enable_sni);

        // Explicit .tls(...) passes through the caller's connector directly without
        // replacing its ClientConfig.
        let mut custom_tls = crate::tls::RustlsConnector::with_webpki_roots();
        custom_tls.config_mut().alpn_protocols = vec![b"custom-test-proto".to_vec()];
        let passthrough_engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .tls(custom_tls.clone()),
        )
        .expect("passthrough tls build");
        let passthrough_tls = passthrough_engine
            .inner
            .core
            .tls
            .as_ref()
            .expect("tls present");
        assert!(Arc::ptr_eq(passthrough_tls.config(), custom_tls.config()));
        assert_eq!(
            passthrough_tls.config().alpn_protocols,
            vec![b"custom-test-proto".to_vec()]
        );

        // .tls_sni(false) disables SNI on a cloned config while preserving custom ALPN
        // and leaving the caller's original connector unmutated.
        let sni_off = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .tls(custom_tls.clone())
                .tls_sni(false),
        )
        .expect("tls_sni(false) build");
        let sni_off_tls = sni_off.inner.core.tls.as_ref().expect("tls present");
        assert!(!sni_off_tls.config().enable_sni);
        assert!(!Arc::ptr_eq(sni_off_tls.config(), custom_tls.config()));
        assert_eq!(
            sni_off_tls.config().alpn_protocols,
            vec![b"custom-test-proto".to_vec()]
        );
        assert!(custom_tls.config().enable_sni);

        // Inverted TLS version range fails cleanly in both modes.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .min_tls_version(crate::tls::TlsVersion::Tls1_3)
                .max_tls_version(crate::tls::TlsVersion::Tls1_2),
        )
        .expect_err("inverted TLS version bounds must fail");
        assert!(
            matches!(
                err.tls(),
                Some(crate::tls::TlsError::InvalidConfig { message })
                    if message.contains("no TLS versions match")
            ),
            "expected TLS version constraint error, got {err:?}"
        );

        // Malformed DER extra root certificate fails cleanly with TlsError::InvalidConfig
        // rather than panicking inside build_tls().
        let bad_cert = crate::tls::Certificate::from_der(vec![0xFF, 0x00, 0x01]);
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .add_root_certificates(&[bad_cert]),
        )
        .expect_err("malformed extra root certificate must fail");
        assert!(
            matches!(err.tls(), Some(crate::tls::TlsError::InvalidConfig { .. })),
            "expected TlsError::InvalidConfig for malformed root cert, got {err:?}"
        );
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn engine_builder_wires_runtime_system_time_to_cookies_and_cache_across_send_and_local() {
    use bytes::Bytes;
    use http::header::{AGE, COOKIE, DATE, EXPIRES, SET_COOKIE};
    use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};

    use crate::cache::HttpCache;
    use crate::client::ResponseProcessing;
    use crate::client::request_flow::{CacheLookupOutcome, RedirectReplayBody};
    use crate::cookie::CookieJar;
    use crate::response::{Response, ResponseBody};

    fn run<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: crate::mode::EngineMode<R, R::Connector, NoopObserver>,
    {
        R::enter(|rt| {
            // 2025-01-01T00:00:10Z
            let wall_start = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_610);
            rt.set_system_time(wall_start);

            let jar = CookieJar::new();
            let cache = HttpCache::for_runtime::<R>();
            let engine = build_via_public_api(
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                    .cookie_jar(jar.clone())
                    .cache(cache.clone()),
            )
            .expect("build with cookie jar and cache");

            let uri: Uri = "http://example.com/resource".parse().unwrap();
            let raw = http::Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "sid=abc; Max-Age=60; Path=/")
                .body(ResponseBody::<M>::from_boxed(M::empty_body()))
                .unwrap();
            let resp = Response::new(raw, uri.clone());

            let reads_before = rt.wall_reads();
            let mut req_headers = HeaderMap::new();
            engine
                .inner
                .core
                .post_execute(
                    &resp,
                    &Method::GET,
                    &uri,
                    &mut req_headers,
                    RedirectReplayBody::Empty,
                    None,
                )
                .expect("post_execute");
            assert!(rt.wall_reads() > reads_before);

            // Before wall clock reaches +60s, Cookie header is attached.
            let mut out_headers = HeaderMap::new();
            let applied = engine.inner.core.prepare_request_headers_tracking(
                &uri,
                None,
                RedirectAuthContext::default(),
                &mut out_headers,
            );
            assert!(applied.is_some());
            assert_eq!(out_headers[COOKIE], "sid=abc");

            // Jumping ONLY virtual wall clock by 60s (0 monotonic elapsed) evicts cookie.
            rt.advance_system_time(Duration::from_secs(60));
            assert_eq!(rt.elapsed(), Duration::ZERO);
            let mut after_headers = HeaderMap::new();
            assert!(
                engine
                    .inner
                    .core
                    .prepare_request_headers_tracking(
                        &uri,
                        None,
                        RedirectAuthContext::default(),
                        &mut after_headers,
                    )
                    .is_none()
            );
            assert!(!after_headers.contains_key(COOKIE));

            // Store a response with Date/Expires via engine.core; wall clock is now
            // 2025-01-01T00:01:10Z (10s after Date 00:01:00 GMT, lifetime 60s).
            let mut cache_headers = HeaderMap::new();
            cache_headers.insert(
                DATE,
                HeaderValue::from_static("Wed, 01 Jan 2025 00:01:00 GMT"),
            );
            cache_headers.insert(
                EXPIRES,
                HeaderValue::from_static("Wed, 01 Jan 2025 00:02:00 GMT"),
            );
            let now = engine.cache().expect("cache present").now();
            let _stored = engine.inner.core.store_cached_response::<M>(
                ResponseProcessing {
                    method: Method::GET,
                    uri: uri.clone(),
                    request_headers: HeaderMap::new(),
                    cache_receipt: Some(crate::cache::CacheReceipt {
                        request_at: now,
                        received_at: now,
                        received_wall: engine.inner.core.wall_now_unix(),
                    }),
                    read_timeout: None,
                    no_decompression: false,
                    bypass_cache: false,
                },
                StatusCode::OK,
                &cache_headers,
                Bytes::from_static(b"cached"),
                None,
            );
            let mut lookup_headers = HeaderMap::new();
            let (CacheLookupOutcome::Fresh(hit), _, _) =
                engine
                    .inner
                    .core
                    .cache_lookup::<M>(&Method::GET, &uri, &mut lookup_headers)
            else {
                panic!("expected fresh cache hit");
            };
            assert_eq!(hit.headers()[AGE], "10");

            #[cfg(all(feature = "http3", feature = "rustls"))]
            {
                use http::header::ALT_SVC;
                use http::uri::Scheme;

                let https_uri: Uri = "https://example.com/resource".parse().unwrap();
                let mut alt_headers = HeaderMap::new();
                // Wall clock is 2025-01-01T00:01:10Z; Date is 20s earlier -> apparent_age = 20s.
                alt_headers.insert(
                    DATE,
                    HeaderValue::from_static("Wed, 01 Jan 2025 00:00:50 GMT"),
                );
                alt_headers.insert(ALT_SVC, HeaderValue::from_static(r#"h3=":8443"; ma=30"#));
                engine
                    .inner
                    .core
                    .cache_alt_svc(&https_uri, &alt_headers, Duration::ZERO);

                let origin = crate::pool::PoolOrigin::new(
                    Scheme::HTTPS,
                    https_uri.authority().expect("https authority"),
                );
                // Remaining ma = 30 - 20 = 10s on the virtual monotonic clock.
                assert_eq!(
                    engine.inner.core.alt_svc_cache.lookup_h3(&origin),
                    Some((None, 8443))
                );
                rt.advance(Duration::from_secs(9));
                assert_eq!(
                    engine.inner.core.alt_svc_cache.lookup_h3(&origin),
                    Some((None, 8443))
                );
                rt.advance(Duration::from_secs(1));
                assert_eq!(engine.inner.core.alt_svc_cache.lookup_h3(&origin), None);
            }
        });
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn request_upgrade_uses_engine_entropy_deterministically_and_fails_closed_across_send_and_local() {
    use base64::Engine as _;
    use http::header::SEC_WEBSOCKET_KEY;

    use crate::core::entropy::SplitMix64;

    fn run<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: crate::mode::EngineMode<R, R::Connector, NoopObserver>,
    {
        R::enter(|rt| {
            rt.set_entropy_seed(0x5EED_0001);
            let engine = build_via_public_api(
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default()),
            )
            .expect("build engine");

            let expected_nonce = SplitMix64::new(0x5EED_0001).next_array::<16>();
            let expected_key = base64::engine::general_purpose::STANDARD.encode(expected_nonce);

            let req = engine
                .get("http://example.com/ws")
                .expect("valid ws uri")
                .upgrade()
                .build()
                .expect("upgrade request should build with virtual entropy");
            assert_eq!(req.headers()[SEC_WEBSOCKET_KEY], expected_key.as_str());
            assert_eq!(rt.entropy_reads(), 1);

            // Failing OS entropy fails closed into `AioductError::Entropy` with
            // no fallback key emitted, both via `build()` and `send()`.
            rt.fail_entropy(Some(AioductError::Entropy {
                os_code: Some(38),
                message: "injected ws entropy failure".to_owned(),
            }));
            let err = engine
                .get("http://example.com/ws")
                .expect("valid ws uri")
                .upgrade()
                .build()
                .unwrap_err();
            assert_eq!(
                err,
                AioductError::Entropy {
                    os_code: Some(38),
                    message: "injected ws entropy failure".to_owned(),
                }
            );
            assert_eq!(rt.entropy_reads(), 2);

            let send_err = rt
                .block_on(
                    engine
                        .get("http://example.com/ws")
                        .expect("valid ws uri")
                        .upgrade()
                        .send(),
                )
                .unwrap_err();
            assert_eq!(
                send_err.inner(),
                Some(&AioductError::Entropy {
                    os_code: Some(38),
                    message: "injected ws entropy failure".to_owned(),
                })
            );
            assert_eq!(rt.entropy_reads(), 3);

            // An earlier deferred builder error is preserved and short-circuits
            // OS entropy sampling inside `upgrade()`.
            let earlier_err = engine
                .get("http://example.com/ws")
                .expect("valid ws uri")
                .bearer_auth("bad\r\ntoken")
                .upgrade()
                .build()
                .unwrap_err();
            assert!(matches!(earlier_err, AioductError::InvalidHeader(_)));
            assert_eq!(rt.entropy_reads(), 3);
        });
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn engine_builder_caches_observer_timing_precision_once_and_propagates_to_observations() {
    use std::sync::Mutex;

    use crate::observer::{
        AttemptEvent, ConnectionObservation, ConnectionObservationEvent, RequestFinish,
        RequestObservation, RequestStart, TimingPrecision,
    };

    #[derive(Clone)]
    struct CountingPrecisionObserver {
        precision: TimingPrecision,
        precision_calls: Arc<AtomicUsize>,
        conn_precisions: Arc<Mutex<Vec<TimingPrecision>>>,
        req_precisions: Arc<Mutex<Vec<TimingPrecision>>>,
    }

    impl Observer for CountingPrecisionObserver {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = Self;

        fn timing_precision(&self) -> TimingPrecision {
            self.precision_calls.fetch_add(1, Ordering::SeqCst);
            self.precision
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (
                Interest::REQUEST_START | Interest::ATTEMPT | Interest::REQUEST_FINISH,
                self.clone(),
            )
        }

        fn begin_connection(&self) -> (Interest, Self) {
            (
                Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                self.clone(),
            )
        }
    }

    impl RequestObservation for CountingPrecisionObserver {
        fn on_request_start(&self, event: &RequestStart<'_>) {
            self.req_precisions
                .lock()
                .unwrap()
                .push(event.at.precision());
        }
        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            let at = match *event {
                AttemptEvent::Started { at, .. }
                | AttemptEvent::RateLimit { at, .. }
                | AttemptEvent::ResponseDisposition { at, .. }
                | AttemptEvent::Failed { at, .. }
                | AttemptEvent::RetryScheduled { at, .. }
                | AttemptEvent::Backoff { at, .. }
                | AttemptEvent::CleanupStarted { at, .. }
                | AttemptEvent::Cleanup { at, .. } => at,
            };
            self.req_precisions.lock().unwrap().push(at.precision());
        }
        fn on_request_finish(&self, event: &RequestFinish<'_>) {
            self.req_precisions
                .lock()
                .unwrap()
                .push(event.at.precision());
        }
    }

    impl ConnectionObservation for CountingPrecisionObserver {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            let at = match *event {
                ConnectionObservationEvent::DialLinked { at, .. }
                | ConnectionObservationEvent::PhaseStarted { at, .. }
                | ConnectionObservationEvent::PhaseCompleted { at, .. }
                | ConnectionObservationEvent::ConnectAttemptStarted { at, .. }
                | ConnectionObservationEvent::ConnectAttemptSucceeded { at, .. }
                | ConnectionObservationEvent::ConnectAttemptFailed { at, .. }
                | ConnectionObservationEvent::ConnectAttemptCancelled { at, .. }
                | ConnectionObservationEvent::ConnectAttemptSelected { at, .. }
                | ConnectionObservationEvent::Established { at, .. }
                | ConnectionObservationEvent::EstablishmentFailed { at, .. }
                | ConnectionObservationEvent::EstablishmentCancelled { at }
                | ConnectionObservationEvent::PoolEligibilityChanged { at, .. }
                | ConnectionObservationEvent::Closed { at, .. }
                | ConnectionObservationEvent::Detached { at } => at,
            };
            self.conn_precisions.lock().unwrap().push(at.precision());
        }
    }

    #[derive(Clone, Default)]
    struct FailingConnector;

    impl ConnectorSend for FailingConnector {
        type Stream = NoopStream;
        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "synthetic dial failure",
            ))
        }
    }

    impl ConnectorLocal for FailingConnector {
        type Stream = NoopStream;
        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "synthetic dial failure",
            ))
        }
    }

    type ForwardResult<M> =
        Result<crate::response::Response<crate::response::ResponseBody<M>>, AioductError>;
    type BoxedForwardFuture<'a, M> = Pin<Box<dyn Future<Output = ForwardResult<M>> + 'a>>;

    trait TestForwardMode<R: RuntimeCompletion>: crate::mode::ExecutionMode + Sized {
        fn send_forward(
            engine: &HttpEngine<R, FailingConnector, CountingPrecisionObserver, Self>,
            req: http::Request<http_body_util::Empty<bytes::Bytes>>,
        ) -> BoxedForwardFuture<'_, Self>;
    }

    impl TestForwardMode<FakeRuntime> for SendMode {
        fn send_forward(
            engine: &HttpEngine<FakeRuntime, FailingConnector, CountingPrecisionObserver, Self>,
            req: http::Request<http_body_util::Empty<bytes::Bytes>>,
        ) -> BoxedForwardFuture<'_, Self> {
            Box::pin(engine.forward(req).upstream("http://example.com").send())
        }
    }

    impl TestForwardMode<FakeLocalRuntime> for LocalMode {
        fn send_forward(
            engine: &HttpEngine<
                FakeLocalRuntime,
                FailingConnector,
                CountingPrecisionObserver,
                Self,
            >,
            req: http::Request<http_body_util::Empty<bytes::Bytes>>,
        ) -> BoxedForwardFuture<'_, Self> {
            Box::pin(engine.forward(req).upstream("http://example.com").send())
        }
    }

    fn run<R, M>()
    where
        R: RuntimeCompletion,
        M: BuildEngineMode<R>
            + EngineMode<R, FailingConnector, CountingPrecisionObserver>
            + TestForwardMode<R>
            + crate::request::RequestMode<R, FailingConnector>,
    {
        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            let calls = Arc::new(AtomicUsize::new(0));
            let conn_precisions = Arc::new(Mutex::new(Vec::new()));
            let req_precisions = Arc::new(Mutex::new(Vec::new()));
            let observer = CountingPrecisionObserver {
                precision,
                precision_calls: calls.clone(),
                conn_precisions: conn_precisions.clone(),
                req_precisions: req_precisions.clone(),
            };

            let engine =
                HttpEngineBuilder::<R, FailingConnector, NoopObserver, M>::new(FailingConnector)
                    .resolve("example.com", SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
                    .observer(observer)
                    .build_inner()
                    .expect("build engine");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "timing_precision() must be queried once at build time"
            );
            assert_eq!(engine.inner.timing_precision, precision);

            let cloned = engine.clone();
            assert_eq!(cloned.inner.timing_precision, precision);
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            let owner = cloned.inner.begin_connection_observation().unwrap();
            owner.emit_established(
                crate::observer::ConnectionAssociation::allocate(),
                http::Version::HTTP_11,
            );
            owner.closed(None);

            // Drive both `RequestBuilder::send()` and `HttpEngine::forward().send()`
            // so request, attempt, forward, and real dispatch connection events
            // all originate from the engine's cached precision without
            // re-querying `timing_precision()`.
            FakeRuntime::enter(|rt| {
                let err = rt
                    .block_on(cloned.get("http://example.com/").expect("valid uri").send())
                    .unwrap_err();
                assert!(err.is_connect());

                let fwd_req = http::Request::builder()
                    .method(http::Method::GET)
                    .uri("/forward")
                    .header(http::header::HOST, "example.com")
                    .body(http_body_util::Empty::<bytes::Bytes>::new())
                    .expect("valid forward request");
                let fwd_err = rt.block_on(M::send_forward(&cloned, fwd_req)).unwrap_err();
                assert!(
                    fwd_err.is_connect(),
                    "expected forward connect error, got: {fwd_err:?}"
                );
            });

            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let conn = conn_precisions.lock().unwrap();
            assert!(
                conn.len() >= 6,
                "expected manual + real dispatch connection events; got {}",
                conn.len()
            );
            assert!(conn.iter().all(|&p| p == precision));
            let req = req_precisions.lock().unwrap();
            assert!(
                req.len() >= 6,
                "expected start, attempt, and finish events across both request and forward; got {}",
                req.len()
            );
            assert!(req.iter().all(|&p| p == precision));
        }
    }

    run::<FakeRuntime, SendMode>();
    run::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn https_service_binding_defaults_enabled_and_preserves_toggle_across_observer_and_clone() {
    let default_send =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .build()
        .unwrap();
    assert!(default_send.inner.core.https_service_binding);
    assert!(default_send.clone().inner.core.https_service_binding);

    let disabled_send =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .https_service_binding(false)
        .observer(NoopObserver)
        .build()
        .unwrap();
    assert!(!disabled_send.inner.core.https_service_binding);
    assert!(!disabled_send.clone().inner.core.https_service_binding);

    let default_local =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector {
                tag: Rc::new(Cell::new(0)),
            },
        )
        .build()
        .unwrap();
    assert!(default_local.inner.core.https_service_binding);

    let disabled_local =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector {
                tag: Rc::new(Cell::new(0)),
            },
        )
        .https_service_binding(false)
        .observer(NoopObserver)
        .build()
        .unwrap();
    assert!(!disabled_local.inner.core.https_service_binding);
    assert!(!disabled_local.clone().inner.core.https_service_binding);
}

#[test]
fn http_engine_clones_and_builds_requests_without_cloning_connector() {
    fn assert_no_connector_clone_bound<R, C, O, M>(engine: &HttpEngine<R, C, O, M>)
    where
        O: crate::observer::Observer,
        O::Context: Clone,
        M: crate::mode::ExecutionMode,
    {
        let cloned = engine.clone();
        assert!(Arc::ptr_eq(&engine.inner, &cloned.inner));
        assert!(Arc::ptr_eq(&engine.observer, &cloned.observer));
        assert!(
            engine
                .get("http://example.test/")
                .unwrap()
                .try_clone()
                .is_some()
        );
        let _ = engine.chunk_download("http://example.test/");
    }

    let send_engine =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .build()
        .unwrap();
    assert_no_connector_clone_bound(&send_engine);

    let local_engine =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector {
                tag: Rc::new(Cell::new(0)),
            },
        )
        .build()
        .unwrap();
    assert_no_connector_clone_bound(&local_engine);
}

#[cfg(feature = "rustls")]
#[test]
fn build_tls_rejects_combining_custom_tls_with_builder_modifiers() {
    crate::tls::install_default_crypto_provider();
    let custom = crate::tls::RustlsConnector::with_webpki_roots();
    let dummy_cert = crate::tls::Certificate::from_der(vec![0x30, 0x00]);
    let dummy_crl = crate::tls::CertificateRevocationList::from_der(vec![0x30, 0x00]);
    let dummy_identity = crate::tls::Identity {
        certs: vec![],
        key: rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            vec![0x30, 0x00],
        )),
    };

    type TestBuilder = HttpEngineBuilder<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>;
    let cases: [(&str, TestBuilder); 7] = [
        (
            "min_tls_version",
            HttpEngineBuilder::new(NoopSendConnector)
                .tls(custom.clone())
                .min_tls_version(crate::tls::TlsVersion::Tls1_3),
        ),
        (
            "max_tls_version",
            HttpEngineBuilder::new(NoopSendConnector)
                .tls(custom.clone())
                .max_tls_version(crate::tls::TlsVersion::Tls1_3),
        ),
        (
            "add_root_certificates",
            HttpEngineBuilder::new(NoopSendConnector)
                .tls(custom.clone())
                .add_root_certificates(&[dummy_cert]),
        ),
        (
            "identity",
            HttpEngineBuilder::new(NoopSendConnector)
                .tls(custom.clone())
                .identity(dummy_identity),
        ),
        (
            "add_crls",
            HttpEngineBuilder::new(NoopSendConnector)
                .tls(custom.clone())
                .add_crls([dummy_crl]),
        ),
        ("danger_accept_invalid_hostnames", {
            let mut builder = HttpEngineBuilder::new(NoopSendConnector).tls(custom.clone());
            builder.inner.danger_accept_invalid_hostnames = true;
            builder
        }),
        (
            "danger_accept_invalid_certs + min_tls_version",
            HttpEngineBuilder::new(NoopSendConnector)
                .danger_accept_invalid_certs()
                .min_tls_version(crate::tls::TlsVersion::Tls1_3),
        ),
    ];

    for (label, builder) in cases {
        let err = builder
            .build()
            .expect_err(&format!("{label} combined with .tls() must fail"));
        assert!(
            matches!(err, AioductError::InvalidConfig { field: "tls", .. }),
            "expected InvalidConfig(field: \"tls\") for {label}, got {err:?}"
        );
    }

    // `.tls(custom)` + `.tls_sni(true)` when SNI is already enabled is a no-op
    // and preserves the shared Arc and resumption store without forking.
    let noop_sni =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .tls(custom.clone())
        .tls_sni(true)
        .build()
        .expect(".tls(custom).tls_sni(true) no-op must succeed");
    assert!(Arc::ptr_eq(
        noop_sni.inner.core.tls.as_ref().expect("tls").config(),
        custom.config(),
    ));

    // `.tls(custom)` + `.tls_sni(false)` flips SNI on a forked config and
    // disables resumption/early_data so cached tickets are not reused cross-SNI.
    let engine = HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
        NoopSendConnector,
    )
    .tls(custom.clone())
    .tls_sni(false)
    .build()
    .expect(".tls(custom).tls_sni(false) must succeed");
    let sni_off_tls = engine.inner.core.tls.as_ref().expect("tls");
    assert!(
        !sni_off_tls.config().enable_sni,
        "tls_sni(false) must disable SNI on the custom connector"
    );
    assert!(!sni_off_tls.config().enable_early_data);
    assert_eq!(
        format!("{:?}", sni_off_tls.config().resumption),
        format!("{:?}", rustls::client::Resumption::disabled())
    );

    // Even a uniquely owned caller-supplied connector isolates resumption when
    // `.tls_sni(...)` changes `enable_sni` (RFC 6066 §3).
    let mut no_sni = custom;
    no_sni.config_mut().enable_sni = false;
    no_sni.config_mut().resumption = rustls::client::Resumption::default();
    let reenabled =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .tls(no_sni)
        .tls_sni(true)
        .build()
        .expect(".tls(custom_no_sni).tls_sni(true) must succeed");
    let reenabled_tls = reenabled.inner.core.tls.as_ref().expect("tls");
    assert!(
        reenabled_tls.config().enable_sni,
        "tls_sni(true) must re-enable SNI on a custom connector that had it disabled"
    );
    assert_eq!(
        format!("{:?}", reenabled_tls.config().resumption),
        format!("{:?}", rustls::client::Resumption::disabled())
    );
}

#[cfg(all(
    target_os = "linux",
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol")
))]
#[test]
fn linux_h3_interface_propagates_and_rejects_invalid_or_factory_configs() {
    fn check<R: crate::runtime::RuntimePoll>() {
        for invalid in ["", "\0lo", "lo\0"] {
            let err = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .interface(invalid)
            .pool_max_connections_per_key(1)
            .http3(crate::Http3Mode::Strict)
            .build()
            .expect_err("empty or NUL-containing interface name must fail build()");
            assert!(
                matches!(
                    err,
                    AioductError::InvalidConfig {
                        field: "interface",
                        ..
                    }
                ),
                "expected InvalidConfig(field: \"interface\") for {invalid:?}, got {err:?}"
            );
        }

        let err = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .interface("lo")
        .h3_udp_socket_factory(FailingH3SocketFactory::new())
        .pool_max_connections_per_key(1)
        .http3(crate::Http3Mode::Strict)
        .build()
        .expect_err("interface + h3_udp_socket_factory must fail closed");
        assert!(
            matches!(err, AioductError::Unsupported(ref msg) if msg.contains("SO_BINDTODEVICE")),
            "expected Unsupported SO_BINDTODEVICE error, got {err:?}"
        );

        let exclusive = HttpEngineBuilder::<R, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .interface("lo")
        .pool_max_connections_per_key(1)
        .http3(crate::Http3Mode::Strict)
        .build()
        .expect("exclusive H3 endpoint with interface must build");
        match exclusive.inner.h3_endpoint.as_ref() {
            Some(crate::h3_transport::Endpoints::Exclusive(cfg)) => {
                assert_eq!(cfg.interface.as_deref(), Some("lo"));
            }
            _ => panic!("expected Exclusive H3 endpoint"),
        }
    }

    crate::tls::install_default_crypto_provider();
    #[cfg(feature = "tokio")]
    check::<crate::runtime::TokioRuntime>();
    #[cfg(feature = "smol")]
    check::<crate::runtime::SmolRuntime>();
}

#[test]
fn shared_store_builder_shortcuts_system_setters_and_limiter_validation_in_send_and_local_modes() {
    use crate::bandwidth::BandwidthLimiter;
    use crate::cache::{CacheConfig, InMemoryCacheStore};

    fn check<R, M>()
    where
        R: FakeBuilderTestRuntime,
        M: crate::mode::EngineMode<R, R::Connector, NoopObserver>,
    {
        // 1. Limiter shortcuts fail cleanly in `build()` on zero / sub-nanosecond limits.
        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .max_requests_per_sec(0),
        )
        .expect_err("zero max_requests_per_sec must fail build()");
        assert!(matches!(
            err,
            AioductError::ZeroLimit {
                field: "max_requests_per_sec"
            }
        ));

        // Exact 1 req/ns boundary succeeds; 1_000_000_001 fails cleanly without
        // repeating the field name in `Display`.
        assert!(
            build_via_public_api(
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                    .max_requests_per_sec(1_000_000_000),
            )
            .is_ok()
        );

        for invalid_rate in [1_000_000_001, u64::MAX] {
            let err = build_via_public_api(
                HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                    .max_requests_per_sec(invalid_rate),
            )
            .expect_err("sub-nanosecond max_requests_per_sec must fail build()");
            assert!(matches!(
                err,
                AioductError::InvalidConfig {
                    field: "max_requests_per_sec",
                    ..
                }
            ));
            let rendered = err.to_string();
            assert!(rendered.contains("1_000_000_000"));
            assert_eq!(rendered.matches("max_requests_per_sec").count(), 1);
        }

        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .max_download_speed(0),
        )
        .expect_err("zero max_download_speed must fail build()");
        assert!(matches!(
            err,
            AioductError::ZeroLimit {
                field: "max_download_speed"
            }
        ));

        // 2. Last-setter-wins across shortcuts, typed runtime setters, and
        //    `system_*` setters, plus verifying `CacheOption::Config` and
        //    `bandwidth_limiter(BandwidthLimiter<R>)` build outside `enter()`.
        let rt_engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .max_requests_per_sec(0)
                .rate_limiter(RateLimiter::for_runtime(25, Duration::from_secs(1)).unwrap())
                .max_download_speed(0)
                .bandwidth_limiter(BandwidthLimiter::for_runtime(4096).unwrap())
                .with_default_cache()
                .with_cache_store(InMemoryCacheStore::new(8))
                .with_cache_config(CacheConfig { max_entries: 1 })
                .with_hsts(),
        )
        .expect("overridden runtime-bound setters must build outside enter()");
        assert!(!rt_engine.cache().expect("cache").is_system_clock());
        assert!(!rt_engine.hsts().expect("hsts").is_system_clock());
        assert!(
            !rt_engine
                .rate_limiter()
                .expect("rate_limiter")
                .is_system_clock()
        );
        assert!(
            !rt_engine
                .bandwidth_limiter()
                .expect("bandwidth_limiter")
                .is_system_clock()
        );
        // Verify `.with_cache_config(CacheConfig { max_entries: 1 })` actually
        // replaced the earlier `.with_cache_store(...)` and enforces capacity 1.
        R::enter(|_| {
            let cache = rt_engine.cache().expect("cache");
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("max-age=60"),
            );
            cache.store(
                &http::Method::GET,
                &"http://example.com/a".parse().unwrap(),
                http::StatusCode::OK,
                &headers,
                &bytes::Bytes::from_static(b"a"),
                &http::HeaderMap::new(),
            );
            cache.store(
                &http::Method::GET,
                &"http://example.com/b".parse().unwrap(),
                http::StatusCode::OK,
                &headers,
                &bytes::Bytes::from_static(b"b"),
                &http::HeaderMap::new(),
            );
            assert_eq!(
                cache.len(),
                1,
                "with_cache_config(max_entries: 1) must enforce configured capacity"
            );
        });

        // Dedicated `.with_cache_store(...)` path (`CacheOption::Store` /
        // `HttpCache::from_boxed_store_for_runtime`) builds outside `enter()`
        // and routes storage operations through the custom backend.
        struct CountingStore {
            inner: InMemoryCacheStore,
            puts: Arc<AtomicUsize>,
        }
        impl crate::CacheStore for CountingStore {
            fn get(&self, method: &http::Method, uri: &http::Uri) -> Vec<crate::CacheEntry> {
                self.inner.get(method, uri)
            }
            fn put(&self, method: &http::Method, uri: &http::Uri, entry: crate::CacheEntry) {
                self.puts.fetch_add(1, Ordering::SeqCst);
                self.inner.put(method, uri, entry);
            }
            fn remove(&self, method: &http::Method, uri: &http::Uri) {
                self.inner.remove(method, uri);
            }
            fn clear(&self) {
                self.inner.clear();
            }
            fn len(&self) -> usize {
                self.inner.len()
            }
        }
        let puts = Arc::new(AtomicUsize::new(0));
        let custom_store_engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .with_cache_store(CountingStore {
                    inner: InMemoryCacheStore::new(4),
                    puts: Arc::clone(&puts),
                }),
        )
        .expect("with_cache_store must build outside enter()");
        assert!(
            !custom_store_engine
                .cache()
                .expect("cache")
                .is_system_clock()
        );
        R::enter(|_| {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("max-age=60"),
            );
            custom_store_engine.cache().expect("cache").store(
                &http::Method::GET,
                &"http://example.com/custom".parse().unwrap(),
                http::StatusCode::OK,
                &headers,
                &bytes::Bytes::from_static(b"custom"),
                &http::HeaderMap::new(),
            );
        });
        assert_eq!(puts.load(Ordering::SeqCst), 1);

        // Overriding an invalid shortcut with a `system_*` setter succeeds;
        // overriding a valid setter with an invalid shortcut fails `build()`.
        let sys_override = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .max_requests_per_sec(0)
                .system_rate_limiter(RateLimiter::new(10, Duration::from_secs(1)).unwrap())
                .max_download_speed(0)
                .system_bandwidth_limiter(BandwidthLimiter::new(1024).unwrap())
                .with_default_cache()
                .system_cache(HttpCache::new())
                .with_hsts()
                .system_hsts(HstsStore::new()),
        )
        .expect("system_* override after zero shortcut must build");
        assert!(sys_override.cache().expect("cache").is_system_clock());
        assert!(sys_override.hsts().expect("hsts").is_system_clock());
        assert!(
            sys_override
                .rate_limiter()
                .expect("rate_limiter")
                .is_system_clock()
        );
        assert!(
            sys_override
                .bandwidth_limiter()
                .expect("bandwidth_limiter")
                .is_system_clock()
        );

        let rt_after_sys = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .system_cache(HttpCache::new())
                .with_default_cache()
                .system_hsts(HstsStore::new())
                .with_hsts()
                .system_rate_limiter(RateLimiter::new(10, Duration::from_secs(1)).unwrap())
                .max_requests_per_sec(10)
                .system_bandwidth_limiter(BandwidthLimiter::new(1024).unwrap())
                .max_download_speed(1024),
        )
        .expect("runtime shortcut override after system_* must build");
        assert!(!rt_after_sys.cache().expect("cache").is_system_clock());
        assert!(!rt_after_sys.hsts().expect("hsts").is_system_clock());
        assert!(
            !rt_after_sys
                .rate_limiter()
                .expect("rate_limiter")
                .is_system_clock()
        );
        assert!(
            !rt_after_sys
                .bandwidth_limiter()
                .expect("bandwidth_limiter")
                .is_system_clock()
        );

        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .rate_limiter(RateLimiter::for_runtime(10, Duration::from_secs(1)).unwrap())
                .max_requests_per_sec(0),
        )
        .expect_err("zero max_requests_per_sec after valid rate_limiter must fail");
        assert!(matches!(
            err,
            AioductError::ZeroLimit {
                field: "max_requests_per_sec"
            }
        ));

        let err = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .bandwidth_limiter(BandwidthLimiter::for_runtime(1024).unwrap())
                .max_download_speed(0),
        )
        .expect_err("zero max_download_speed after valid bandwidth_limiter must fail");
        assert!(matches!(
            err,
            AioductError::ZeroLimit {
                field: "max_download_speed"
            }
        ));

        // 3. Explicit `system_*` setters attach SystemClock stores and expose them
        //    through borrowed `HttpEngine` getters.
        let sys_engine = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default())
                .system_cache(HttpCache::new())
                .system_hsts(HstsStore::new())
                .system_rate_limiter(RateLimiter::new(10, Duration::from_secs(1)).unwrap())
                .system_bandwidth_limiter(BandwidthLimiter::new(1024).unwrap()),
        )
        .expect("system_* setters must build");
        assert!(sys_engine.cache().expect("cache").is_system_clock());
        assert!(sys_engine.hsts().expect("hsts").is_system_clock());
        assert!(
            sys_engine
                .rate_limiter()
                .expect("rate_limiter")
                .is_system_clock()
        );
        assert!(
            sys_engine
                .bandwidth_limiter()
                .expect("bandwidth_limiter")
                .is_system_clock()
        );

        // 4. Default engine returns `None` from all four getters.
        let bare = build_via_public_api(
            HttpEngineBuilder::<R, R::Connector, NoopObserver, M>::new(R::Connector::default()),
        )
        .expect("default engine");
        assert!(bare.cache().is_none());
        assert!(bare.hsts().is_none());
        assert!(bare.rate_limiter().is_none());
        assert!(bare.bandwidth_limiter().is_none());
    }

    check::<FakeRuntime, SendMode>();
    check::<FakeLocalRuntime, LocalMode>();
}

#[test]
fn build_skips_eager_clock_reads_and_shares_one_timeline_across_core_pool_and_h2c_probe() {
    type EnterFake = fn(Box<dyn FnOnce(&FakeHandle)>);

    fn check<R, C, M>(connector: C, enter: EnterFake)
    where
        R: RuntimeCompletion<Mode = M>,
        C: 'static,
        M: BuildEngineMode<R> + EngineMode<R, C, NoopObserver>,
    {
        enter(Box::new(move |rt| {
            let reads_before = rt.mono_reads();
            let engine = HttpEngineBuilder::<R, C, NoopObserver, M>::new(connector)
                .build()
                .expect("engine should build without reading the clock");
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "HttpEngineBuilder::build() must not eagerly call R::now()"
            );

            // Advancing time before first clock access must anchor all three
            // components to the same post-advance origin on first resolution.
            rt.advance(Duration::from_secs(3));
            let core_clock = engine.inner.core.clock.clock_for_runtime::<R>();
            assert_eq!(rt.mono_reads(), reads_before + 1);
            let pool_clock = engine.inner.core.pool.clock();
            assert_eq!(
                rt.mono_reads(),
                reads_before + 1,
                "pool must reuse the already-anchored LazyMonoClock without re-reading R::now()"
            );
            core_clock.assert_same_timeline(pool_clock);

            // Verify H2cProbeCache shares the exact same timeline (zero extra anchor read).
            let key = crate::h2c_probe::H2cProbeKey::new(
                http::uri::Scheme::HTTP,
                "shared-clock.example:80".parse().unwrap(),
                crate::pool::ProxyRoute::DIRECT,
                None,
            )
            .endpoint("127.0.0.1:80".parse().unwrap());
            let reads_before_miss = rt.mono_reads();
            assert!(!engine.inner.core.h2c_probe_cache.can_follow_h1(&key));
            assert_eq!(rt.mono_reads(), reads_before_miss);
            let token = match engine
                .inner
                .core
                .h2c_probe_cache
                .begin_endpoint_probe(key.clone())
            {
                crate::h2c_probe::H2cProbeAction::Probe(t) => *t,
                crate::h2c_probe::H2cProbeAction::UseH1 => panic!("expected Probe"),
            };
            engine
                .inner
                .core
                .h2c_probe_cache
                .confirm_h2c_endpoint(token);
            assert_eq!(
                engine.inner.core.h2c_probe_cache.lookup_endpoint(&key),
                Some(true)
            );
            // Advancing past the 5m TTL expires the entry on the shared timeline.
            rt.advance(Duration::from_secs(301));
            assert_eq!(
                engine.inner.core.h2c_probe_cache.lookup_endpoint(&key),
                None
            );

            // Verify AltSvcCache shares the exact same LazyMonoClock (identical
            // post-advance MonoTime anchor and runtime-coherent withdrawal).
            #[cfg(all(feature = "http3", feature = "rustls"))]
            {
                let reads_before_alt = rt.mono_reads();
                let alt_now = engine.inner.core.alt_svc_cache.now();
                assert_eq!(
                    rt.mono_reads(),
                    reads_before_alt + 1,
                    "alt_svc_cache.now() must sample R::now() exactly once"
                );
                assert_eq!(
                    alt_now,
                    core_clock.now(),
                    "alt_svc_cache must share HttpEngineCore.clock's already-anchored timeline"
                );

                let origin =
                    PoolOrigin::new(Scheme::HTTPS, &Authority::from_static("shared-h3.example"));
                let entries = crate::alt_svc::parse_alt_svc_headers_at(
                    [r#"h3=":443"; ma=10"#],
                    Duration::ZERO,
                    alt_now,
                )
                .unwrap();
                engine
                    .inner
                    .core
                    .alt_svc_cache
                    .insert(origin.clone(), entries);
                let mut withdrawn = std::pin::pin!(
                    engine
                        .inner
                        .core
                        .alt_svc_cache
                        .origin_h3_withdrawn::<R>(&origin)
                );
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
                rt.advance(Duration::from_secs(10));
                assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            }
        }));
    }

    check::<FakeRuntime, _, SendMode>(NoopSendConnector, |f| FakeRuntime::enter(f));
    check::<FakeLocalRuntime, _, LocalMode>(LocalNoopConnector::default(), |f| {
        FakeLocalRuntime::enter(f)
    });

    // Verify HTTP/3 endpoint assembly (`Endpoints` on SendMode and
    // `LocalEndpoints` on LocalMode, covering both Exclusive and Shared modes)
    // skips eager `R::now()` reads on `build()` and shares `HttpEngineCore.clock`
    // without touching any OS UDP sockets.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        use crate::quic::{H3UdpSender, H3UdpSocket, H3UdpSocketFactory, UdpRecvMeta, UdpTransmit};

        #[derive(Debug)]
        struct PendingStubSender;
        impl H3UdpSender for PendingStubSender {
            fn poll_send(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _transmit: &UdpTransmit<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        #[derive(Debug)]
        struct PendingStubSocket(std::net::SocketAddr);
        impl H3UdpSocket for PendingStubSocket {
            fn create_sender(self: Arc<Self>) -> std::pin::Pin<Box<dyn H3UdpSender>> {
                Box::pin(PendingStubSender)
            }
            fn poll_recv(
                &self,
                _cx: &mut std::task::Context<'_>,
                _bufs: &mut [std::io::IoSliceMut<'_>],
                _meta: &mut [UdpRecvMeta],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending
            }
            fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
                Ok(self.0)
            }
        }

        struct StubUdpFactory;
        impl H3UdpSocketFactory for StubUdpFactory {
            fn bind_shared(
                &self,
                local: std::net::SocketAddr,
            ) -> std::io::Result<Arc<dyn H3UdpSocket>> {
                let port = if local.port() == 0 {
                    44444
                } else {
                    local.port()
                };
                Ok(Arc::new(PendingStubSocket(std::net::SocketAddr::new(
                    local.ip(),
                    port,
                ))))
            }
            fn bind_exclusive(
                &self,
                local: std::net::IpAddr,
                _remote: std::net::SocketAddr,
            ) -> std::io::Result<Box<dyn H3UdpSocket>> {
                Ok(Box::new(PendingStubSocket(std::net::SocketAddr::new(
                    local, 44445,
                ))))
            }
        }

        fn check_h3<R, C, M>(
            make_connector: fn() -> C,
            is_shared: fn(&M::H3Endpoints) -> bool,
            read_quic_now: fn(&M::H3Endpoints) -> crate::core::time::MonoTime,
            enter: EnterFake,
        ) where
            R: RuntimeCompletion<Mode = M>,
            C: 'static,
            M: BuildEngineMode<R> + EngineMode<R, C, NoopObserver>,
        {
            for max_per_key in [2usize, 0usize] {
                enter(Box::new(move |rt| {
                    let reads_before = rt.mono_reads();
                    let engine = HttpEngineBuilder::<R, C, NoopObserver, M>::new(make_connector())
                        .http3(crate::Http3Mode::Strict)
                        .h3_udp_socket_factory(Arc::new(StubUdpFactory))
                        .pool_max_connections_per_key(max_per_key)
                        .build()
                        .expect("HTTP/3 engine should build without eagerly reading R::now()");
                    assert_eq!(
                        rt.mono_reads(),
                        reads_before,
                        "HTTP/3 build(max_per_key={max_per_key}) must not eagerly call R::now()"
                    );
                    let endpoint = engine
                        .inner
                        .h3_endpoint
                        .as_ref()
                        .expect("HTTP/3 endpoint must be built");
                    assert_eq!(
                        is_shared(endpoint),
                        max_per_key == 0,
                        "max_per_key={max_per_key} must select the expected Shared/Exclusive endpoint variant"
                    );
                    // Anchor `HttpEngineCore.clock`, advance virtual time, then
                    // read the QUIC runtime clock: a separate unshared
                    // `LazyMonoClock` would anchor at `+7s` and return
                    // `MonoTime::ZERO`, whereas sharing `HttpEngineCore.clock`
                    // returns `MonoTime::ZERO + 7s`.
                    let core_clock = engine.inner.core.clock.clock_for_runtime::<R>();
                    assert_eq!(core_clock.now(), crate::core::time::MonoTime::ZERO);
                    rt.advance(Duration::from_secs(7));
                    assert_eq!(
                        read_quic_now(endpoint),
                        core_clock.now(),
                        "H3 endpoint (max_per_key={max_per_key}) must share HttpEngineCore.clock"
                    );
                }));
            }
        }

        check_h3::<FakeRuntime, _, SendMode>(
            || NoopSendConnector,
            |ep| matches!(ep, crate::h3_transport::Endpoints::Shared(_)),
            crate::h3_transport::Endpoints::quic_now,
            |f| FakeRuntime::enter(f),
        );
        check_h3::<FakeLocalRuntime, _, LocalMode>(
            LocalNoopConnector::default,
            |ep| matches!(ep, crate::h3_transport::LocalEndpoints::Shared(_)),
            crate::h3_transport::LocalEndpoints::quic_now,
            |f| FakeLocalRuntime::enter(f),
        );
    }
}

#[cfg(feature = "dns")]
#[test]
fn build_inner_wires_runtime_bound_dns_resolver_and_shortcuts() {
    use crate::dns::driver::LoopbackDnsServer;
    use crate::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
    use crate::runtime::fake::poll_external_io;

    // 60s TTL ensures `SystemClock` assertions never race wall-clock execution
    // on slow CI runners while `FakeRuntime` advances virtual time instantly.
    let server = LoopbackDnsServer::start(60, Ipv4Addr::new(192, 0, 2, 55));
    let cfg = DnsConfig::from_name_servers([NameServer::udp(server.addr()).unwrap()])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(5))
        .with_attempts(1)
        .with_cache_max_entries(16);

    // 1. `.dns(cfg)` builds a client-owned runtime-bound `DnsResolver<FakeRuntime>`
    //    lazily without touching `FakeRuntime::now()` during `.build()`.
    let engine_shortcut =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .dns(cfg.clone())
        .build()
        .expect("builder with .dns() must build outside FakeRuntime");

    // 2. `.dns_resolver(DnsResolver<FakeRuntime>)` attaches a shared runtime-bound
    //    resolver (type-checked to match `FakeRuntime`).
    let shared_rt_dns = DnsResolver::builder()
        .config(cfg.clone())
        .build_for_runtime::<FakeRuntime>()
        .unwrap();
    let engine_attached =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .dns_resolver(shared_rt_dns.clone())
        .build()
        .expect("builder with .dns_resolver() must build outside FakeRuntime");

    // 3. `.resolver(DnsResolver<SystemClock>)` attaches a cross-runtime SystemClock resolver.
    let sys_dns = DnsResolver::from_config(cfg.clone());
    let engine_system =
        HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
            NoopSendConnector,
        )
        .resolver(sys_dns)
        .build()
        .expect("builder with .resolver(DnsResolver<SystemClock>) must build");

    // 4. `LocalMode` (`FakeLocalRuntime`) builders support `.dns(cfg)` and
    //    `.dns_resolver(DnsResolver<FakeLocalRuntime>)` outside `enter(...)`.
    let local_rt_dns = DnsResolver::builder()
        .config(cfg.clone())
        .build_for_runtime::<FakeLocalRuntime>()
        .unwrap();
    let local_shortcut =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .dns(cfg)
        .build()
        .expect("LocalMode builder with .dns() must build outside FakeLocalRuntime");
    let local_attached =
        HttpEngineBuilder::<FakeLocalRuntime, LocalNoopConnector, NoopObserver, LocalMode>::new(
            LocalNoopConnector::default(),
        )
        .dns_resolver(local_rt_dns.clone())
        .build()
        .expect("LocalMode builder with .dns_resolver() must build outside FakeLocalRuntime");

    // 5. `.dns_from_system()`, `.dns_over_tls()`, and `.dns_over_https()` build
    //    lazily outside `FakeRuntime::enter` without calling `FakeRuntime::now()`.
    match HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
        NoopSendConnector,
    )
    .dns_from_system()
    {
        Ok(builder) => {
            let engine = builder
                .build()
                .expect("builder with .dns_from_system() must build outside FakeRuntime");
            assert!(engine.inner.core.resolver.is_some());
        }
        Err(err) => {
            assert!(
                matches!(err, AioductError::Unsupported(_)),
                "unexpected error from dns_from_system: {err:?}"
            );
        }
    }
    #[cfg(feature = "dot")]
    {
        let dot_engine =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_tls(Ipv4Addr::new(1, 1, 1, 1).into(), "one.one.one.one")
            .unwrap()
            .build()
            .expect("builder with .dns_over_tls() must build outside FakeRuntime");
        assert!(dot_engine.inner.core.resolver.is_some());
    }
    #[cfg(feature = "doh")]
    {
        let doh_engine =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_https(Ipv4Addr::new(1, 1, 1, 1).into(), "cloudflare-dns.com")
            .unwrap()
            .build()
            .expect("builder with .dns_over_https() must build outside FakeRuntime");
        assert!(doh_engine.inner.core.resolver.is_some());
    }
    #[cfg(feature = "doh3")]
    {
        let doh3_engine =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_http3(Ipv4Addr::new(1, 1, 1, 1).into(), "cloudflare-dns.com")
            .unwrap()
            .build()
            .expect("builder with .dns_over_http3() must build outside FakeRuntime");
        assert!(doh3_engine.inner.core.resolver.is_some());

        let doh3_v6 =
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_http3(
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
                "cloudflare-dns.com",
            )
            .unwrap()
            .build()
            .expect("IPv6 .dns_over_http3() must build outside FakeRuntime");
        assert!(doh3_v6.inner.core.resolver.is_some());

        assert!(matches!(
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_http3(Ipv4Addr::UNSPECIFIED.into(), "cloudflare-dns.com"),
            Err(AioductError::InvalidUrl(_))
        ));
        assert!(matches!(
            HttpEngineBuilder::<FakeRuntime, NoopSendConnector, NoopObserver, SendMode>::new(
                NoopSendConnector,
            )
            .dns_over_http3(Ipv4Addr::new(1, 1, 1, 1).into(), "bad host"),
            Err(AioductError::InvalidUrl(_))
        ));
    }

    FakeRuntime::enter(|rt| {
        // Check `.dns(cfg)` cache expires with FakeRuntime virtual clock.
        let r1 = engine_shortcut.inner.core.resolver.as_ref().unwrap();
        let req = ResolveRequest::new("shortcut.example.test", 443)
            .with_address_family(AddressFamily::Ipv4Only);
        let addrs = poll_external_io(r1.resolve(req.clone()).drive::<FakeRuntime>()).unwrap();
        assert_eq!(addrs, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 1);

        rt.advance(Duration::from_secs(30));
        let cached = rt
            .block_on(r1.resolve(req.clone()).drive::<FakeRuntime>())
            .unwrap();
        assert_eq!(cached, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 1);

        rt.advance(Duration::from_secs(31));
        let refreshed = poll_external_io(r1.resolve(req).drive::<FakeRuntime>()).unwrap();
        assert_eq!(refreshed, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 2);

        // Check `.dns_resolver(shared)` shares cache between engine and direct handle.
        let r2 = engine_attached.inner.core.resolver.as_ref().unwrap();
        let shared_req = ResolveRequest::new("shared.example.test", 443)
            .with_address_family(AddressFamily::Ipv4Only);
        let addrs2 =
            poll_external_io(r2.resolve(shared_req.clone()).drive::<FakeRuntime>()).unwrap();
        assert_eq!(addrs2, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 3);

        // Direct handle reads the same cache entry before 60s TTL expires.
        rt.advance(Duration::from_secs(25));
        let hit = rt
            .block_on(shared_rt_dns.resolve(shared_req.clone()))
            .unwrap();
        assert_eq!(hit, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 3);

        // Advancing past 60s expires it for both.
        rt.advance(Duration::from_secs(36));
        let miss = poll_external_io(shared_rt_dns.resolve(shared_req)).unwrap();
        assert_eq!(miss, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 4);

        // Check `.resolver(DnsResolver<SystemClock>)` is NOT expired by FakeRuntime jumps.
        let r3 = engine_system.inner.core.resolver.as_ref().unwrap();
        let sys_req = ResolveRequest::new("system.example.test", 443)
            .with_address_family(AddressFamily::Ipv4Only);
        let addrs3 = poll_external_io(r3.resolve(sys_req.clone()).drive::<FakeRuntime>()).unwrap();
        assert_eq!(addrs3, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 5);

        rt.advance(Duration::from_secs(120));
        let still_cached = rt
            .block_on(r3.resolve(sys_req).drive::<FakeRuntime>())
            .unwrap();
        assert_eq!(still_cached, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 5);
    });

    FakeLocalRuntime::enter(|rt| {
        let lr1 = local_shortcut.inner.core.resolver.as_ref().unwrap();
        let req1 = ResolveRequest::new("local-shortcut.example.test", 443)
            .with_address_family(AddressFamily::Ipv4Only);
        let addrs =
            poll_external_io(lr1.resolve(req1.clone()).drive::<FakeLocalRuntime>()).unwrap();
        assert_eq!(addrs, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 6);

        rt.advance(Duration::from_secs(61));
        let refreshed = poll_external_io(lr1.resolve(req1).drive::<FakeLocalRuntime>()).unwrap();
        assert_eq!(refreshed, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 7);

        let lr2 = local_attached.inner.core.resolver.as_ref().unwrap();
        let req2 = ResolveRequest::new("local-shared.example.test", 443)
            .with_address_family(AddressFamily::Ipv4Only);
        let addrs2 =
            poll_external_io(lr2.resolve(req2.clone()).drive::<FakeLocalRuntime>()).unwrap();
        assert_eq!(addrs2, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 8);

        let cached = rt.block_on(local_rt_dns.resolve(req2.clone())).unwrap();
        assert_eq!(cached, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 8);

        rt.advance(Duration::from_secs(61));
        let miss = poll_external_io(local_rt_dns.resolve(req2)).unwrap();
        assert_eq!(miss, vec!["192.0.2.55:443".parse().unwrap()]);
        assert_eq!(server.query_count(), 9);
    });
}

#[test]
fn observer_erasure_elides_noop_and_shares_custom_observer_arc() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, Interest, NoopRequestObservation,
        Observer, RequestInfo, TimingPrecision,
    };

    struct ConnFactoryObserver {
        conn_begins: Arc<AtomicUsize>,
        req_begins: Arc<AtomicUsize>,
        seen_contexts: Arc<Mutex<Vec<u64>>>,
    }

    struct NullConnObs;
    impl ConnectionObservation for NullConnObs {
        fn on_connection(&self, _event: &ConnectionObservationEvent<'_>) {}
    }

    impl Observer for ConnFactoryObserver {
        type Context = u64;
        type Observation = NoopRequestObservation;
        type ConnectionObservation = NullConnObs;

        fn begin(
            &self,
            _info: RequestInfo<'_>,
            context: Option<u64>,
        ) -> (Interest, NoopRequestObservation) {
            self.req_begins.fetch_add(1, Ordering::SeqCst);
            if let Some(ctx) = context {
                self.seen_contexts.lock().unwrap().push(ctx);
            }
            (
                Interest::REQUEST_START | Interest::REQUEST_FINISH,
                NoopRequestObservation,
            )
        }

        fn begin_connection(&self) -> (Interest, NullConnObs) {
            self.conn_begins.fetch_add(1, Ordering::SeqCst);
            (
                Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                NullConnObs,
            )
        }

        fn timing_precision(&self) -> TimingPrecision {
            TimingPrecision::Precise
        }
    }

    #[derive(Clone, Default)]
    struct ImmediateFailConnector;

    impl ConnectorSend for ImmediateFailConnector {
        type Stream = NoopStream;
        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "synthetic dial failure",
            ))
        }
    }

    impl ConnectorLocal for ImmediateFailConnector {
        type Stream = NoopStream;
        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "synthetic dial failure",
            ))
        }
    }

    // 1. NoopObserver elides the erased ConnectionObserverFactory entirely.
    let noop_engine =
        HttpEngineBuilder::<FakeRuntime, ImmediateFailConnector, NoopObserver, SendMode>::new(
            ImmediateFailConnector,
        )
        .build()
        .expect("noop engine build");
    assert!(
        noop_engine.inner.connection_observer.is_none(),
        "NoopObserver must not allocate or store a dyn ConnectionObserverFactory"
    );
    assert_eq!(Arc::strong_count(&noop_engine.observer), 1);
    assert!(noop_engine.inner.begin_connection_observation().is_none());

    // 2. Custom observer shares the single Arc<O> control block with the erased factory.
    let conn_begins = Arc::new(AtomicUsize::new(0));
    let req_begins = Arc::new(AtomicUsize::new(0));
    let seen_contexts = Arc::new(Mutex::new(Vec::new()));
    let custom_engine =
        HttpEngineBuilder::<FakeRuntime, ImmediateFailConnector, NoopObserver, SendMode>::new(
            ImmediateFailConnector,
        )
        .resolve(
            "example.invalid",
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
        )
        .observer(ConnFactoryObserver {
            conn_begins: Arc::clone(&conn_begins),
            req_begins: Arc::clone(&req_begins),
            seen_contexts: Arc::clone(&seen_contexts),
        })
        .build()
        .expect("custom engine build");
    assert!(custom_engine.inner.connection_observer.is_some());
    assert_eq!(
        Arc::strong_count(&custom_engine.observer),
        2,
        "erased connection_observer must share the existing Arc<O> without an extra allocation"
    );
    let conn_owner = custom_engine.inner.begin_connection_observation();
    assert!(conn_owner.is_some());
    assert_eq!(conn_begins.load(Ordering::SeqCst), 1);
    drop(conn_owner);

    // 3. RequestBuilder & ForwardBuilder honor disable_observation, builder_error skip,
    //    typed observation_context, and Send futures in SendMode.
    fn assert_send_future<F: Future + Send>(f: F) -> F {
        f
    }

    FakeRuntime::enter(|rt| {
        // Deferred builder_error must skip Observer::begin.
        let invalid_fut = assert_send_future(
            custom_engine
                .get("http://example.invalid/")
                .unwrap()
                .bearer_auth("bad\r\ntoken")
                .observation_context(11)
                .send(),
        );
        assert!(rt.block_on(invalid_fut).is_err());
        assert_eq!(req_begins.load(Ordering::SeqCst), 0);

        // disable_observation() must skip Observer::begin.
        let disabled_fut = assert_send_future(
            custom_engine
                .get("http://example.invalid/")
                .unwrap()
                .observation_context(22)
                .disable_observation()
                .send(),
        );
        assert!(rt.block_on(disabled_fut).is_err());
        assert_eq!(req_begins.load(Ordering::SeqCst), 0);

        // Normal request must deliver typed O::Context.
        let observed_fut = assert_send_future(
            custom_engine
                .get("http://example.invalid/")
                .unwrap()
                .observation_context(33)
                .send(),
        );
        let observed_err = rt.block_on(observed_fut).unwrap_err();
        assert!(
            observed_err.is_connect(),
            "unexpected error: {observed_err:?}"
        );
        assert_eq!(req_begins.load(Ordering::SeqCst), 1);

        // ForwardBuilder: disable_observation skips Observer::begin; normal forward delivers context.
        let fwd_req = http::Request::builder()
            .method(http::Method::GET)
            .uri("/x")
            .header(http::header::HOST, "example.invalid")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let disabled_fwd = assert_send_future(
            custom_engine
                .forward(fwd_req)
                .upstream("http://example.invalid")
                .observation_context(44)
                .disable_observation()
                .send(),
        );
        let disabled_fwd_err = rt.block_on(disabled_fwd).unwrap_err();
        assert!(
            disabled_fwd_err.is_connect(),
            "unexpected error: {disabled_fwd_err:?}"
        );
        assert_eq!(req_begins.load(Ordering::SeqCst), 1);

        let fwd_req2 = http::Request::builder()
            .method(http::Method::GET)
            .uri("/y")
            .header(http::header::HOST, "example.invalid")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let observed_fwd = assert_send_future(
            custom_engine
                .forward(fwd_req2)
                .upstream("http://example.invalid")
                .observation_context(55)
                .send(),
        );
        let observed_fwd_err = rt.block_on(observed_fwd).unwrap_err();
        assert!(
            observed_fwd_err.is_connect(),
            "unexpected error: {observed_fwd_err:?}"
        );
        assert_eq!(req_begins.load(Ordering::SeqCst), 2);
        assert_eq!(*seen_contexts.lock().unwrap(), vec![33, 55]);
    });

    // 4. LocalMode shares the exact same NoopObserver elision and custom Arc sharing.
    let local_noop = HttpEngineBuilder::<
        FakeLocalRuntime,
        ImmediateFailConnector,
        NoopObserver,
        LocalMode,
    >::new(ImmediateFailConnector)
    .build()
    .expect("local noop engine build");
    assert!(local_noop.inner.connection_observer.is_none());

    let local_conn_begins = Arc::new(AtomicUsize::new(0));
    let local_req_begins = Arc::new(AtomicUsize::new(0));
    let local_contexts = Arc::new(Mutex::new(Vec::new()));
    let local_custom = HttpEngineBuilder::<
        FakeLocalRuntime,
        ImmediateFailConnector,
        NoopObserver,
        LocalMode,
    >::new(ImmediateFailConnector)
    .resolve(
        "example.invalid",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
    )
    .observer(ConnFactoryObserver {
        conn_begins: Arc::clone(&local_conn_begins),
        req_begins: Arc::clone(&local_req_begins),
        seen_contexts: Arc::clone(&local_contexts),
    })
    .build()
    .expect("local custom engine build");
    assert_eq!(Arc::strong_count(&local_custom.observer), 2);
    assert!(local_custom.inner.begin_connection_observation().is_some());
    assert_eq!(local_conn_begins.load(Ordering::SeqCst), 1);

    FakeLocalRuntime::enter(|rt| {
        assert!(
            rt.block_on(
                local_custom
                    .get("http://example.invalid/")
                    .unwrap()
                    .observation_context(77)
                    .send()
            )
            .is_err()
        );
        assert_eq!(local_req_begins.load(Ordering::SeqCst), 1);
        assert_eq!(*local_contexts.lock().unwrap(), vec![77]);
    });
}
