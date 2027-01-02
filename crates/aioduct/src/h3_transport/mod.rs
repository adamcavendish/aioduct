#![cfg_attr(feature = "__fuzz", allow(missing_docs))]
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::borrow::Cow;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::{Future, poll_fn};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::io;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::net::{IpAddr, SocketAddr};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::pin;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::rc::Rc;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::sync::Arc;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::Poll;

#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::AddressFamily;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::body::{BoxBodyLocal, BoxBodySend};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::client::DispatchDeadline;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::clock::MonoClock;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::core::time::MonoTime;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::endpoint_discovery::membership::canonical_address;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::error::{AioductError, NoEndpointsReason};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::mode::{ExecutionMode, LocalMode, SendMode};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::observer::{ConnectionObservationOwner, TransportKind};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::pool::{ActiveReservation, BalancedDial, DialCandidates, PooledConnection};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::quic::{H3UdpSocketFactory, LocalQuicConnection, QuicConnection};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::task_group::TaskGroup;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

mod admission;
#[cfg(all(test, feature = "compio", feature = "http3", feature = "rustls"))]
mod compio_tests;
mod connection;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod control_sync;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod endpoint;
pub(crate) mod error;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod fuzz_shim;
mod handshake;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use endpoint::UdpBindOptions;
#[cfg(all(feature = "http3", feature = "rustls"))]
use endpoint::{LocalSharedEndpoints, SharedEndpoints};
#[cfg(all(feature = "http3", feature = "rustls"))]
use handshake::finish_connect;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use handshake::{
    HandshakeFailure, classify as handshake_failure, identity_failure, is_local_candidate_retryable,
};

mod lifecycle;
mod ownership;
mod request;
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
mod request_open;
mod response;
#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) mod test_peer;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod upgrade;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) mod zero_rtt;

#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) use request::send_on_h3;
#[cfg(all(test, feature = "compio", feature = "http3", feature = "rustls"))]
#[allow(unused_imports)] // Consumed by compio HTTP/3 transport tests.
pub(crate) use request::send_on_h3_local;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use request::{
    H3ReplayEvidence, H3SendOutcome, SentInEarlyData, connection_is_unusable, is_endpoint_failure,
    replay_evidence, send_request, send_request_local, send_request_pooled,
    send_request_pooled_local,
};
#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) use transport_impl::connect_h3;
#[cfg(all(test, feature = "compio", feature = "http3", feature = "rustls"))]
#[allow(unused_imports)] // Consumed by compio HTTP/3 transport tests.
pub(crate) use transport_impl::connect_h3_local;
#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
use transport_impl::prepare_h3_with_group;
#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) use transport_impl::quic_client_config;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use transport_impl::{
    DialTarget, Endpoints, ExclusiveConfig, FreshZeroRttH3, H3Acquisition, H3Connection,
    H3SendRequest, LocalEndpoints, LocalExclusiveConfig, connect_h3_addrs, connect_h3_addrs_local,
    permits_tcp_fallback, transport_addr, validate_sni_for_host,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use upgrade::H3UpgradeIo;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use zero_rtt::{ZeroRttKey, ZeroRttStore};

#[cfg(all(feature = "http3", feature = "rustls"))]
mod transport_impl {
    use super::*;

    pub(crate) type H3SendRequest = connection::H3ClientSender;

    pub(crate) struct H3Connection<B = BoxBodySend> {
        pub(super) send_request: ownership::Sender,
        pub(super) admission: admission::Admission,
        pub(super) control_sync: control_sync::ControlSync,
        pub(super) lifecycle: lifecycle::LifecycleHandle<B>,
        pub(super) clock: MonoClock,
        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(super) active_streams: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<B> H3Connection<B> {
        fn new(
            send_request: H3SendRequest,
            admission: admission::Admission,
            lifecycle: lifecycle::LifecycleHandle<B>,
        ) -> Self {
            #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
            let active_streams = send_request.active_streams_counter();
            let control_sync = send_request.control_sync();
            let clock = send_request.clock();
            Self {
                send_request: lifecycle.core.requests.sender(send_request),
                admission,
                control_sync,
                lifecycle,
                clock,
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                active_streams,
            }
        }

        pub(crate) fn is_ready(&self) -> bool {
            !self.lifecycle.core.tasks.is_closing() && self.send_request.is_ready()
        }

        pub(crate) fn admission_closed(&self) -> impl std::future::Future<Output = ()> + use<B> {
            self.admission.clone().closed()
        }

        pub(crate) fn is_quic_connected(&self) -> bool {
            self.send_request
                .clone_raw()
                .is_ok_and(|raw| raw.is_quic_connected())
        }

        pub(crate) fn wait_quic_connected(
            &self,
        ) -> Result<crate::quic::QuicZeroRttAccepted, AioductError> {
            let raw = self.send_request.clone_raw()?;
            Ok(raw.wait_quic_connected())
        }

        pub(crate) async fn wait_1rtt_ready(&self) -> Result<bool, AioductError> {
            let raw = self.send_request.clone_raw()?;
            raw.wait_1rtt_ready()
                .await
                .map_err(AioductError::HttpProtocol)
        }

        pub(crate) fn peer_certificates(
            &self,
        ) -> Option<Vec<rustls::pki_types::CertificateDer<'static>>> {
            self.send_request
                .clone_raw()
                .ok()
                .and_then(|raw| raw.peer_certificates())
        }

        /// Wait for the peer's initial HTTP/3 `SETTINGS` frame and report
        /// whether it advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`
        /// (RFC 9220 §3).
        ///
        /// Returns `Some(true)` when enabled, `Some(false)` when the peer sent
        /// `SETTINGS` without enabling Extended `CONNECT`, and `None` when the
        /// connection closed or failed before valid `SETTINGS` arrived (so the
        /// caller's send path can apply normal pre-submit recovery and
        /// `GOAWAY`/protocol-error resolution).
        pub(crate) async fn wait_connect_protocol(&self) -> Option<bool> {
            let Ok(raw) = self.send_request.clone_raw() else {
                return None;
            };
            match lifecycle::until_driver_ends(
                &self.lifecycle.core.driver,
                raw.wait_connect_protocol(),
            )
            .await
            {
                Ok(connection::H3ConnectProtocolState::Enabled) => Some(true),
                Ok(connection::H3ConnectProtocolState::Disabled) => Some(false),
                Ok(connection::H3ConnectProtocolState::Closed) | Err(_) => None,
            }
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(super) async fn wait_peer_settings(&self) {
            if let Ok(raw) = self.send_request.clone_raw() {
                raw.wait_peer_settings().await;
            }
        }
    }

    impl<B> Clone for H3Connection<B> {
        fn clone(&self) -> Self {
            Self {
                send_request: self.send_request.clone(),
                admission: self.admission.clone(),
                control_sync: self.control_sync.clone(),
                lifecycle: self.lifecycle.clone(),
                clock: self.clock,
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                active_streams: Arc::clone(&self.active_streams),
            }
        }
    }

    pub(super) trait H3TransportMode: ExecutionMode {
        type QuicConn: lifecycle::AsQuicConnection;

        fn attach_activated(
            connection: &Self::QuicConn,
            pooled: PooledConnection<Self::BoxBody>,
            driver: connection::H3ClientDriver,
            lifecycle: lifecycle::LifecycleHandle<Self::BoxBody>,
        ) -> Result<Option<PooledConnection<Self::BoxBody>>, AioductError>;
    }

    fn build_activated_driver<B: 'static>(
        mut pooled: PooledConnection<B>,
        driver: connection::H3ClientDriver,
        lifecycle: lifecycle::LifecycleHandle<B>,
        driver_conn: QuicConnection,
    ) -> Result<Option<(PooledConnection<B>, impl Future<Output = ()> + use<B>)>, AioductError>
    {
        let quic_driver = lifecycle.core.driver.clone();
        let tx_flush_conn = driver_conn.clone();
        let driver_task =
            lifecycle.core.tasks.track_with_retirement_deferral(
                || {
                    // Struct field drop order is declaration order even when the
                    // attached future is dropped while still `Unresumed` before
                    // its first poll: `Drop::drop` runs first (draining any
                    // already-buffered peer `GOAWAY` or protocol error before
                    // finalizing `outcome` and closing QUIC), and THEN `driver`
                    // drops (`ControlSendGuard` and `control_sync.finish()`).
                    struct ActivatedDriver<B> {
                        outcome: Option<lifecycle::DriverOutcome<B>>,
                        driver: connection::H3ClientDriver,
                    }

                    impl<B> Drop for ActivatedDriver<B> {
                        fn drop(&mut self) {
                            if let Some(outcome) = self.outcome.take() {
                                let fallback = outcome.cancel_cause();
                                let cause = if std::thread::panicking() {
                                    self.driver.close_admission_without_drain(fallback)
                                } else {
                                    self.driver.finalize_terminal(fallback)
                                };
                                outcome.finish(cause);
                            }
                        }
                    }

                    // Only emit `Established` and arm `DriverOutcome` once the
                    // task slot is reserved in the group; a concurrent retirement
                    // before this point must drop `HandshakeGuard` cleanly with
                    // `H3_NO_ERROR` and zero `Established`/`Closed` callbacks.
                    pooled.observe_established();
                    let metrics = std::sync::Arc::clone(&pooled.metrics);
                    let mut activated = ActivatedDriver {
                        outcome: Some(lifecycle.driver(metrics, driver_conn)),
                        driver,
                    };
                    async move {
                        let result =
                            lifecycle::until_driver_ends(
                                &quic_driver,
                                poll_fn(|cx| activated.driver.poll_drive(cx)),
                            )
                            .await
                            .unwrap_or_else(|driver_err| {
                                // If the QUIC driver reported termination first, run
                                // one bounded non-blocking drain and drive `Admission`
                                // to `Terminal` (preserving buffered GOAWAY, protocol
                                // violations, `local_close`, and any already-decoded
                                // peer QUIC close reason) before `outcome.finish` and
                                // `driver` drop wake `ControlSync` waiters.
                                let close_reason = activated
                                    .outcome
                                    .as_ref()
                                    .and_then(lifecycle::DriverOutcome::connection_close_reason);
                                activated.driver.finalize_terminal(
                                    lifecycle::established_driver_cause(&driver_err, close_reason),
                                )
                            });
                        if let Some(outcome) = activated.outcome.take() {
                            outcome.finish(result);
                        }
                        drop(activated);
                    }
                },
                move || tx_flush_conn.tx_flush_in_progress(),
            );
        let Some(driver_task) = driver_task else {
            if lifecycle.core.tasks.retired_by_pool() {
                return Ok(None);
            }
            let error = lifecycle::connection_error(
                lifecycle.cause().unwrap_or_else(lifecycle::driver_lost),
            );
            pooled.metrics.observe_establishment_failed(&error);
            return Err(error);
        };
        pooled.task_group = Some(lifecycle.core.tasks.clone());
        Ok(Some((pooled, driver_task)))
    }

    impl H3TransportMode for SendMode {
        type QuicConn = QuicConnection;

        fn attach_activated(
            connection: &QuicConnection,
            pooled: PooledConnection<BoxBodySend>,
            driver: connection::H3ClientDriver,
            lifecycle: lifecycle::LifecycleHandle<BoxBodySend>,
        ) -> Result<Option<PooledConnection<BoxBodySend>>, AioductError> {
            let Some((pooled, driver_task)) =
                build_activated_driver(pooled, driver, lifecycle, connection.clone())?
            else {
                return Ok(None);
            };
            // Attach HTTP/3 supervision directly onto the connection's single
            // unified QUIC driver task (no second background task per connection).
            connection.attach_driver_task(Box::pin(driver_task));
            Ok(Some(pooled))
        }
    }

    impl H3TransportMode for LocalMode {
        type QuicConn = LocalQuicConnection;

        fn attach_activated(
            connection: &LocalQuicConnection,
            pooled: PooledConnection<BoxBodyLocal>,
            driver: connection::H3ClientDriver,
            lifecycle: lifecycle::LifecycleHandle<BoxBodyLocal>,
        ) -> Result<Option<PooledConnection<BoxBodyLocal>>, AioductError> {
            let Some((pooled, driver_task)) =
                build_activated_driver(pooled, driver, lifecycle, connection.as_quic().clone())?
            else {
                return Ok(None);
            };
            connection.attach_driver_task(Box::pin(driver_task));
            Ok(Some(pooled))
        }
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn connect_h3<R: RuntimePoll>(
        quic_conn: QuicConnection,
        observation: Option<ConnectionObservationOwner>,
    ) -> impl std::future::Future<Output = Result<PooledConnection<BoxBodySend>, AioductError>>
    {
        let handshake = lifecycle::HandshakeGuard::new(quic_conn);
        async move {
            let clock = MonoClock::for_runtime::<R>();
            let prepared = prepare_h3_with_group::<SendMode>(
                handshake,
                observation,
                TaskGroup::default(),
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                clock.now(),
            )
            .await?;
            match prepared.activate()? {
                Some(pooled) => Ok(pooled),
                None => Err(lifecycle::connection_error(lifecycle::pool_retired())),
            }
        }
    }

    #[cfg(all(test, feature = "compio"))]
    pub(crate) fn connect_h3_local<R: RuntimeLocal>(
        quic_conn: LocalQuicConnection,
        observation: Option<ConnectionObservationOwner>,
    ) -> impl std::future::Future<Output = Result<PooledConnection<BoxBodyLocal>, AioductError>>
    {
        let handshake = lifecycle::HandshakeGuard::new(quic_conn);
        async move {
            let clock = MonoClock::for_runtime::<R>();
            let prepared = prepare_h3_with_group::<LocalMode>(
                handshake,
                observation,
                TaskGroup::default(),
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                clock.now(),
            )
            .await?;
            match prepared.activate()? {
                Some(pooled) => Ok(pooled),
                None => Err(lifecycle::connection_error(lifecycle::pool_retired())),
            }
        }
    }

    pub(super) struct PreparedH3Connection<M: H3TransportMode = SendMode> {
        // Declare `handshake` BEFORE `driver` so dropping an unactivated
        // `PreparedH3Connection` closes QUIC with `H3_NO_ERROR` before the
        // client's outgoing control stream drops (RFC 9114 §6.2.1).
        handshake: lifecycle::HandshakeGuard<M::QuicConn>,
        pooled: PooledConnection<M::BoxBody>,
        driver: connection::H3ClientDriver,
        lifecycle: lifecycle::LifecycleHandle<M::BoxBody>,
        driver_connection: M::QuicConn,
    }

    impl<M: H3TransportMode> PreparedH3Connection<M> {
        pub(super) fn activate(self) -> Result<Option<PooledConnection<M::BoxBody>>, AioductError> {
            let Self {
                pooled,
                driver,
                lifecycle,
                driver_connection,
                handshake,
            } = self;
            // Keep `handshake` armed across `attach_activated` so retirement or
            // failure closes QUIC cleanly with `H3_NO_ERROR` instead of
            // `H3_INTERNAL_ERROR`.
            let Some(pooled) = M::attach_activated(&driver_connection, pooled, driver, lifecycle)?
            else {
                return Ok(None);
            };
            handshake.disarm();
            Ok(Some(pooled))
        }
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(super) async fn prepare_h3_with_group<M: H3TransportMode>(
        handshake: lifecycle::HandshakeGuard<M::QuicConn>,
        observation: Option<ConnectionObservationOwner>,
        tasks: TaskGroup,
        max_field_section_size: u64,
        clock: MonoClock,
        created_at: MonoTime,
    ) -> Result<PreparedH3Connection<M>, AioductError> {
        prepare_h3_with_group_and_zero_rtt(
            handshake,
            observation,
            tasks,
            max_field_section_size,
            clock,
            created_at,
            None,
        )
        .await
    }

    pub(super) async fn prepare_h3_with_group_and_zero_rtt<M: H3TransportMode>(
        handshake: lifecycle::HandshakeGuard<M::QuicConn>,
        observation: Option<ConnectionObservationOwner>,
        tasks: TaskGroup,
        max_field_section_size: u64,
        clock: MonoClock,
        created_at: MonoTime,
        zero_rtt: Option<connection::ZeroRttDriverConfig>,
    ) -> Result<PreparedH3Connection<M>, AioductError> {
        let driver_connection = handshake.connection.clone();
        let quic = lifecycle::AsQuicConnection::as_quic(&driver_connection);
        let lifecycle = lifecycle::LifecycleHandle::<M::BoxBody>::new(quic.driver().clone(), tasks);
        let result = lifecycle::until_driver_ends(
            &lifecycle.core.driver,
            connection::H3ClientDriver::new_with_zero_rtt(
                quic,
                max_field_section_size,
                clock,
                zero_rtt,
            ),
        )
        .await;
        let (driver, send_request) = result
            .unwrap_or_else(|outcome| {
                Err(lifecycle::setup_driver_cause(&outcome, quic.close_reason()))
            })
            .map_err(|e| {
                let e = lifecycle::prefer_driver_cause(e, &lifecycle.core.driver);
                let error = lifecycle::connection_error(e);
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                error
            })?;

        let admission = send_request.admission().clone();
        let pooled = PooledConnection::new_h3_with_observation(
            H3Connection::new(send_request, admission, lifecycle.clone()),
            observation,
            created_at,
        );
        Ok(PreparedH3Connection {
            pooled,
            driver,
            lifecycle,
            driver_connection,
            handshake,
        })
    }

    pub enum Endpoints {
        Shared(Box<SharedEndpoints>),
        Exclusive(ExclusiveConfig),
    }

    pub struct ExclusiveConfig {
        pub(super) runtime: Arc<dyn crate::quic::QuicRuntime>,
        pub(super) client: quinn_proto::ClientConfig,
        pub(super) zero_rtt: Option<endpoint::ZeroRttEndpointConfig>,
        pub(super) local: Option<IpAddr>,
        #[cfg(target_os = "linux")]
        pub(crate) interface: Option<String>,
        pub(super) socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
        pub(super) max_field_section_size: u64,
        pub(super) sni_enabled: bool,
    }

    pub enum LocalEndpoints {
        Shared(Box<LocalSharedEndpoints>),
        Exclusive(LocalExclusiveConfig),
    }

    pub struct LocalExclusiveConfig {
        pub(super) runtime: Rc<dyn crate::quic::LocalQuicRuntime>,
        pub(super) client: quinn_proto::ClientConfig,
        pub(super) zero_rtt: Option<endpoint::ZeroRttEndpointConfig>,
        pub(super) local: Option<IpAddr>,
        #[cfg(target_os = "linux")]
        pub(crate) interface: Option<String>,
        pub(super) socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
        pub(super) max_field_section_size: u64,
        pub(super) sni_enabled: bool,
    }

    fn validate_udp_bind_options(
        bind: &UdpBindOptions<'_>,
        finite: bool,
        has_socket_factory: bool,
    ) -> Result<(), AioductError> {
        crate::http3::validate_h3_local_port(bind.port, finite)?;
        #[cfg(target_os = "linux")]
        if let Some(iface) = bind.interface {
            if iface.is_empty() || iface.as_bytes().contains(&0) {
                return Err(AioductError::InvalidConfig {
                    field: "interface",
                    message:
                        "network interface name must be non-empty and must not contain NUL bytes"
                            .to_owned(),
                });
            }
            if has_socket_factory {
                return Err(AioductError::Unsupported(
                    "HTTP/3 custom UDP socket factory cannot enforce Linux interface binding (SO_BINDTODEVICE)"
                        .to_owned(),
                ));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = has_socket_factory;
        Ok(())
    }

    fn admission_family_for(families: (bool, bool), preference: AddressFamily) -> AddressFamily {
        match families {
            (true, false) => AddressFamily::Ipv4Only,
            (false, true) => AddressFamily::Ipv6Only,
            _ => preference,
        }
    }

    impl Endpoints {
        fn max_field_section_size(&self) -> u64 {
            match self {
                Self::Shared(shared) => shared.max_field_section_size,
                Self::Exclusive(config) => config.max_field_section_size,
            }
        }

        fn sni_enabled(&self) -> bool {
            match self {
                Self::Shared(shared) => shared.sni_enabled,
                Self::Exclusive(config) => config.sni_enabled,
            }
        }

        fn zero_rtt_config(&self) -> Option<&endpoint::ZeroRttEndpointConfig> {
            match self {
                Self::Shared(shared) => shared.zero_rtt.as_ref(),
                Self::Exclusive(config) => config.zero_rtt.as_ref(),
            }
        }

        #[cfg(test)]
        pub(crate) fn has_zero_rtt(&self) -> bool {
            self.zero_rtt_config().is_some()
        }

        pub(crate) fn families(&self) -> (bool, bool) {
            match self {
                Self::Shared(shared) => (shared.has_ipv4, shared.has_ipv6),
                Self::Exclusive(config) => (
                    config.local.is_none_or(|ip| ip.is_ipv4()),
                    config.local.is_none_or(|ip| ip.is_ipv6()),
                ),
            }
        }

        // Discovery already applies strict DNS and bind filters. Shared UDP
        // sockets can impose an additional restriction specific to QUIC.
        pub(crate) fn admission_family(&self, preference: AddressFamily) -> AddressFamily {
            admission_family_for(self.families(), preference)
        }

        #[cfg(test)]
        pub(crate) fn quic_now(&self) -> MonoTime {
            match self {
                Self::Shared(shared) => shared.quic_now(),
                Self::Exclusive(config) => config.runtime.now(),
            }
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(crate) fn new<R: RuntimePoll>(
            tls: Arc<rustls::ClientConfig>,
            local: Option<IpAddr>,
            finite: bool,
        ) -> Result<Self, AioductError> {
            Self::new_with::<R>(
                MonoClock::for_runtime::<R>(),
                tls,
                UdpBindOptions::from_local(local),
                finite,
                None,
                None,
                false,
            )
        }

        #[allow(
            clippy::too_many_arguments,
            reason = "internal HTTP/3 endpoint builder inputs"
        )]
        pub(crate) fn new_with<R: RuntimePoll>(
            clock: MonoClock,
            tls: Arc<rustls::ClientConfig>,
            mut bind: UdpBindOptions<'_>,
            finite: bool,
            h3_config: Option<&crate::http3::Http3Config>,
            socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
            zero_rtt: bool,
        ) -> Result<Self, AioductError> {
            validate_udp_bind_options(&bind, finite, socket_factory.is_some())?;
            let max_field_section_size = h3_config.map_or(
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                crate::http3::Http3Config::resolved_max_field_section_size,
            );
            let sni_enabled = tls.enable_sni;
            let (client, base_tls, transport_config) = quic_client_config_parts(tls, h3_config)?;
            let zero_rtt_cfg = zero_rtt.then(|| endpoint::ZeroRttEndpointConfig {
                base_tls,
                transport_config,
                store: Arc::new(ZeroRttStore::new()),
            });
            bind.local = bind.local.map(|ip| ip.to_canonical());
            let runtime: Arc<dyn crate::quic::QuicRuntime> =
                Arc::new(crate::quic::RuntimePollQuic::<R>::with_clock(clock));
            if finite {
                Ok(Self::Exclusive(ExclusiveConfig {
                    runtime,
                    client,
                    zero_rtt: zero_rtt_cfg,
                    local: bind.local,
                    #[cfg(target_os = "linux")]
                    interface: bind.interface.map(str::to_owned),
                    socket_factory,
                    max_field_section_size,
                    sni_enabled,
                }))
            } else {
                // Eagerly bind and validate OS / factory UDP sockets without
                // requiring an active Tokio runtime context; reactor wrapping
                // and `EndpointDriver` spawning happen lazily on the first dial.
                Ok(Self::Shared(Box::new(SharedEndpoints::bind_with_factory(
                    runtime,
                    &client,
                    zero_rtt_cfg,
                    bind,
                    socket_factory.as_deref(),
                    max_field_section_size,
                    sni_enabled,
                )?)))
            }
        }
    }

    impl LocalEndpoints {
        fn max_field_section_size(&self) -> u64 {
            match self {
                Self::Shared(shared) => shared.max_field_section_size,
                Self::Exclusive(config) => config.max_field_section_size,
            }
        }

        fn sni_enabled(&self) -> bool {
            match self {
                Self::Shared(shared) => shared.sni_enabled,
                Self::Exclusive(config) => config.sni_enabled,
            }
        }

        fn zero_rtt_config(&self) -> Option<&endpoint::ZeroRttEndpointConfig> {
            match self {
                Self::Shared(shared) => shared.zero_rtt.as_ref(),
                Self::Exclusive(config) => config.zero_rtt.as_ref(),
            }
        }

        #[cfg(test)]
        pub(crate) fn has_zero_rtt(&self) -> bool {
            self.zero_rtt_config().is_some()
        }

        pub(crate) fn families(&self) -> (bool, bool) {
            match self {
                Self::Shared(shared) => (shared.has_ipv4, shared.has_ipv6),
                Self::Exclusive(config) => (
                    config.local.is_none_or(|ip| ip.is_ipv4()),
                    config.local.is_none_or(|ip| ip.is_ipv6()),
                ),
            }
        }

        pub(crate) fn admission_family(&self, preference: AddressFamily) -> AddressFamily {
            admission_family_for(self.families(), preference)
        }

        #[cfg(test)]
        pub(crate) fn quic_now(&self) -> MonoTime {
            match self {
                Self::Shared(shared) => shared.quic_now(),
                Self::Exclusive(config) => config.runtime.now(),
            }
        }

        #[cfg(all(test, feature = "compio"))]
        pub(crate) fn new<R: RuntimeLocal>(
            tls: Arc<rustls::ClientConfig>,
            local: Option<IpAddr>,
            finite: bool,
        ) -> Result<Self, AioductError> {
            Self::new_with::<R>(
                MonoClock::for_runtime::<R>(),
                tls,
                UdpBindOptions::from_local(local),
                finite,
                None,
                None,
                false,
            )
        }

        #[allow(
            clippy::too_many_arguments,
            reason = "internal local HTTP/3 endpoint builder inputs"
        )]
        pub(crate) fn new_with<R: RuntimeLocal>(
            clock: MonoClock,
            tls: Arc<rustls::ClientConfig>,
            mut bind: UdpBindOptions<'_>,
            finite: bool,
            h3_config: Option<&crate::http3::Http3Config>,
            socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
            zero_rtt: bool,
        ) -> Result<Self, AioductError> {
            validate_udp_bind_options(&bind, finite, socket_factory.is_some())?;
            let max_field_section_size = h3_config.map_or(
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                crate::http3::Http3Config::resolved_max_field_section_size,
            );
            let sni_enabled = tls.enable_sni;
            let (client, base_tls, transport_config) = quic_client_config_parts(tls, h3_config)?;
            let zero_rtt_cfg = zero_rtt.then(|| endpoint::ZeroRttEndpointConfig {
                base_tls,
                transport_config,
                store: Arc::new(ZeroRttStore::new()),
            });
            bind.local = bind.local.map(|ip| ip.to_canonical());
            let runtime: Rc<dyn crate::quic::LocalQuicRuntime> =
                Rc::new(crate::quic::RuntimeLocalQuic::<R>::with_clock(clock));
            if finite {
                Ok(Self::Exclusive(LocalExclusiveConfig {
                    runtime,
                    client,
                    zero_rtt: zero_rtt_cfg,
                    local: bind.local,
                    #[cfg(target_os = "linux")]
                    interface: bind.interface.map(str::to_owned),
                    socket_factory,
                    max_field_section_size,
                    sni_enabled,
                }))
            } else {
                // Eagerly bind and validate OS / factory UDP sockets without
                // requiring an active `compio` runtime context; socket wrap
                // and `spawn_local` happen lazily on the first QUIC dial.
                Ok(Self::Shared(Box::new(
                    LocalSharedEndpoints::bind_with_factory(
                        runtime,
                        &client,
                        zero_rtt_cfg,
                        bind,
                        socket_factory.as_deref(),
                        max_field_section_size,
                        sni_enabled,
                    )?,
                )))
            }
        }
    }

    pub(crate) struct DialTarget<'a, F> {
        pub(crate) addrs: &'a [SocketAddr],
        pub(crate) server_name: &'a str,
        pub(crate) is_current: F,
        pub(crate) deadline: DispatchDeadline,
        pub(crate) zero_rtt_key: Option<ZeroRttKey>,
        pub(crate) allow_zero_rtt: bool,
    }

    /// Private, unconfirmed 0-RTT HTTP/3 connection awaiting 1-RTT handshake
    /// completion (`Event::Connected` + `verify_h3_alpn`) before publication
    /// into the shared pool and `san_index`.
    pub(crate) struct FreshZeroRttH3<B = BoxBodySend> {
        pub(crate) pooled: PooledConnection<B>,
        pub(crate) retain_peer_chain: bool,
        pub(crate) zero_rtt_key: ZeroRttKey,
        pub(crate) zero_rtt_store: Arc<ZeroRttStore>,
    }

    /// Only a fresh sender still needs publication and an exchange tracker.
    pub(crate) enum H3Acquisition<B = BoxBodySend> {
        Fresh(PooledConnection<B>),
        FreshZeroRtt(Box<FreshZeroRttH3<B>>),
        Reuse(PooledConnection<B>),
    }

    /// A managed or opportunistic alternative can fall back to TCP on
    /// connectivity or local address-family unavailability, while TLS
    /// certificate, identity, ALPN, config, and protocol errors fail closed.
    ///
    /// Includes `NoEndpointsReason::AddressFamilyMismatch` so a UDP-only family
    /// restriction (such as an IPv4-only custom UDP socket factory or host
    /// lacking IPv6 UDP) falls back cleanly to TCP; if the client's own
    /// `AddressFamily` excludes the resolved addresses, TCP fallback still
    /// fails with `AddressFamilyMismatch`.
    pub(crate) fn permits_tcp_fallback(error: &AioductError) -> bool {
        let error = error.unwrap_context();
        matches!(
            error,
            AioductError::ConnectTimeout
                | AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::AllIsolated
                        | NoEndpointsReason::AddressFamilyMismatch,
                }
        ) || handshake::is_candidate_retryable(error)
    }

    /// Enforce RFC 9114 §3.2: HTTP/3 requests targeting a domain name require
    /// TLS Server Name Indication (SNI), whereas IP literals remain permitted.
    pub(crate) fn validate_sni_for_host(sni_enabled: bool, host: &str) -> Result<(), AioductError> {
        if !sni_enabled && !crate::http_field::is_ip_literal(host) {
            //= references/rfc/rfc9114.txt#section-3.2
            //# HTTP/3 clients MUST support a mechanism to indicate the
            //# target host to the server during the TLS handshake.  If the server is
            //# identified by a domain name ([DNS-TERMS]), clients MUST send the
            //# Server Name Indication (SNI; [RFC6066]) TLS extension unless an
            //# alternative mechanism to indicate the target host is used.
            return Err(AioductError::InvalidConfig {
                field: "tls_sni",
                message: "HTTP/3 requests to a domain name require TLS Server Name Indication (SNI) per RFC 9114 §3.2"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// An ordinary Alt-Svc handshake can finish after the advertisement expires.
    /// Managed races stop on route loss and skip individual withdrawn generations.
    pub(crate) async fn connect_h3_addrs<'a, R: RuntimePoll>(
        endpoints: &'a Endpoints,
        dials: &'a mut DialCandidates<PooledConnection<BoxBodySend>>,
        active: &'a mut ActiveReservation<BoxBodySend>,
        target: DialTarget<'a, impl Fn() -> bool + Send + Sync + 'a>,
        retain_peer_chain: bool,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce() + Send,
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let mut on_quic_complete = Some(on_quic_complete);
        let mut call_on_quic_complete = move || {
            if let Some(callback) = on_quic_complete.take() {
                callback();
            }
        };
        let target_erased = DialTarget {
            addrs: target.addrs,
            server_name: target.server_name,
            is_current: &target.is_current as &(dyn Fn() -> bool + Send + Sync),
            deadline: target.deadline,
            zero_rtt_key: target.zero_rtt_key,
            allow_zero_rtt: target.allow_zero_rtt,
        };
        connect_h3_addrs_erased::<R>(
            endpoints,
            dials,
            active,
            target_erased,
            retain_peer_chain,
            observation,
            &mut call_on_quic_complete,
        )
        .await
    }

    async fn connect_h3_addrs_erased<'a, 'cb, R: RuntimePoll>(
        endpoints: &'a Endpoints,
        dials: &'a mut DialCandidates<PooledConnection<BoxBodySend>>,
        active: &'a mut ActiveReservation<BoxBodySend>,
        target: DialTarget<'a, &'cb (dyn Fn() -> bool + Send + Sync)>,
        retain_peer_chain: bool,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: &'cb mut (dyn FnMut() + Send),
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let route_is_current = target.is_current;
        if let Err(error) = validate_sni_for_host(endpoints.sni_enabled(), target.server_name) {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            return Err(error);
        }
        // The initial reservation authorizes only the selected address. Each
        // additional member must obtain its own slot before touching a socket.
        let member = dials.member_address();
        if let Some(addr) = member
            && !target
                .addrs
                .iter()
                .any(|&peer| canonical_address(peer) == addr)
        {
            dials.release_unstarted();
            return Ok(None);
        }
        let addrs = match h3_candidate_addrs_for_families(endpoints.families(), target.addrs) {
            Ok(addrs) => addrs,
            Err(_) if !route_is_current() => {
                dials.release_unstarted();
                return Ok(None);
            }
            Err(error) => {
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };

        if let Some(observation) = observation.as_ref() {
            observation.emit_establishment_phase_started(
                crate::observer::ConnectionEstablishmentPhase::QuicConnect,
            );
        }
        let server_name = target.server_name;
        let zero_rtt_cfg = endpoints.zero_rtt_config();
        let mut active_zero_rtt: Option<ActiveZeroRtt> = None;
        let connected = if member.is_some() {
            let allow_0rtt_once = std::sync::atomic::AtomicBool::new(target.allow_zero_rtt);
            let connect = |ticket, addr: SocketAddr| {
                let allow_0rtt = allow_0rtt_once.swap(false, std::sync::atomic::Ordering::AcqRel);
                let zcfg = zero_rtt_cfg.cloned();
                async move {
                    // A failed attempt and its successor can share one outer poll.
                    // Check after the observer callback, before touching the socket.
                    target.deadline.check()?;
                    match plan_member_dial(zcfg, server_name, addr, allow_0rtt)? {
                        MemberDialPlan::ZeroRtt {
                            cfg,
                            store,
                            key,
                            conn_gen,
                            remembered_settings,
                        } => {
                            let outcome = match endpoints {
                                Endpoints::Shared(shared) => {
                                    shared
                                        .connect_0rtt::<R>(ticket, addr, server_name, cfg)
                                        .await?
                                }
                                Endpoints::Exclusive(config) => {
                                    config
                                        .connect_0rtt::<R>(ticket, addr, server_name, cfg)
                                        .await?
                                }
                            };
                            Ok(match outcome {
                                handshake::ConnectedQuicHandshake::ZeroRtt {
                                    connection,
                                    accepted,
                                } => (
                                    connection,
                                    Some(ActiveZeroRtt {
                                        store,
                                        key,
                                        conn_gen,
                                        active: Some((remembered_settings, accepted)),
                                    }),
                                ),
                                handshake::ConnectedQuicHandshake::OneRtt(connection) => (
                                    connection,
                                    Some(ActiveZeroRtt {
                                        store,
                                        key,
                                        conn_gen,
                                        active: None,
                                    }),
                                ),
                            })
                        }
                        MemberDialPlan::OneRtt { cfg, meta } => {
                            let connection = match endpoints {
                                Endpoints::Shared(shared) => {
                                    shared.connect::<R>(ticket, addr, server_name, cfg).await?
                                }
                                Endpoints::Exclusive(config) => {
                                    config.connect::<R>(ticket, addr, server_name, cfg).await?
                                }
                            };
                            Ok((connection, meta))
                        }
                    }
                }
            };
            let outcome = {
                let race = dials.race_quic::<R, _, _>(
                    active,
                    &addrs,
                    route_is_current,
                    observation
                        .as_ref()
                        .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                    connect,
                    target.deadline,
                );
                pin!(race).await
            };
            match outcome {
                Ok(BalancedDial::Connected((handshake, zrtt), candidate, addr)) => {
                    active_zero_rtt = zrtt;
                    Ok(Some(((handshake, candidate), addr)))
                }
                Ok(BalancedDial::Reuse(sender)) => {
                    // Dropping a late handoff returns its unsubmitted stream credit.
                    target.deadline.check()?;
                    return Ok(Some(H3Acquisition::Reuse(*sender)));
                }
                Ok(BalancedDial::Reroute) => {
                    dials.release_unstarted();
                    return Ok(None);
                }
                Err(error) => Err(error),
            }
        } else {
            let start = || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
                R::spawn_send(observe.run());
                Ok::<_, io::Error>((candidate, ticket))
            };
            let mut fallback_addrs: Option<Vec<SocketAddr>> = None;
            let mut single_0rtt_result: Option<
                Result<Option<ConnectedQuic<SendMode>>, AioductError>,
            > = None;

            // Single-target 0-RTT fast path (RFC 8470 §4: never race 0-RTT
            // across multiple addresses simultaneously).
            if target.allow_zero_rtt
                && let (Some(zcfg), Some(zkey)) = (zero_rtt_cfg, target.zero_rtt_key.as_ref())
                && let Some(dial_info) = zcfg.store.lookup_for_dial(zkey)
            {
                let chosen = dial_info
                    .last_addr
                    .filter(|addr| addrs.contains(addr))
                    .unwrap_or(addrs[0]);
                if !route_is_current() {
                    dials.release_unstarted();
                    return Ok(None);
                }
                target.deadline.check()?;
                let (cfg, conn_gen) =
                    zcfg.client_config(zkey.clone(), Some(dial_info.ticket_gen))?;
                let attempt = async {
                    let (candidate, ticket) = start().await?;
                    let outcome = match endpoints {
                        Endpoints::Shared(shared) => {
                            shared
                                .connect_0rtt::<R>(ticket, chosen, server_name, cfg)
                                .await?
                        }
                        Endpoints::Exclusive(config) => {
                            config
                                .connect_0rtt::<R>(ticket, chosen, server_name, cfg)
                                .await?
                        }
                    };
                    Ok::<_, AioductError>((outcome, candidate))
                }
                .await;
                match attempt {
                    Ok((
                        handshake::ConnectedQuicHandshake::ZeroRtt {
                            connection,
                            accepted,
                        },
                        candidate,
                    )) => {
                        active_zero_rtt = Some(ActiveZeroRtt {
                            store: Arc::clone(&zcfg.store),
                            key: zkey.clone(),
                            conn_gen,
                            active: Some((dial_info.remembered_settings, accepted)),
                        });
                        single_0rtt_result = Ok(Some(((connection, candidate), chosen))).into();
                    }
                    Ok((handshake::ConnectedQuicHandshake::OneRtt(connection), candidate)) => {
                        active_zero_rtt = Some(ActiveZeroRtt {
                            store: Arc::clone(&zcfg.store),
                            key: zkey.clone(),
                            conn_gen,
                            active: None,
                        });
                        single_0rtt_result = Ok(Some(((connection, candidate), chosen))).into();
                    }
                    Err(error) => {
                        zcfg.store.clear_last_addr(zkey);
                        let remaining: Vec<SocketAddr> =
                            addrs.iter().copied().filter(|&a| a != chosen).collect();
                        if handshake::is_candidate_retryable(&error) && !remaining.is_empty() {
                            fallback_addrs = Some(remaining);
                        } else {
                            single_0rtt_result = Some(Err(error));
                        }
                    }
                }
            }

            if let Some(result) = single_0rtt_result {
                result
            } else {
                let dial_addrs: &[SocketAddr] = fallback_addrs.as_deref().unwrap_or(&addrs);
                let zkey_ref = target.zero_rtt_key.as_ref();
                let make_1rtt_cfg = || -> Result<
                    (Option<quinn_proto::ClientConfig>, Option<ActiveZeroRtt>),
                    AioductError,
                > {
                    match (zero_rtt_cfg, zkey_ref) {
                        (Some(zcfg), Some(zkey)) => {
                            let (cfg, conn_gen) = zcfg.client_config(zkey.clone(), None)?;
                            Ok((
                                Some(cfg),
                                Some(ActiveZeroRtt {
                                    store: Arc::clone(&zcfg.store),
                                    key: zkey.clone(),
                                    conn_gen,
                                    active: None,
                                }),
                            ))
                        }
                        _ => Ok((None, None)),
                    }
                };
                let raced = match endpoints {
                    // An older dial can win before the race first polls the next address.
                    // On a shared endpoint, start its record in the dial itself.
                    Endpoints::Shared(shared) => {
                        crate::happy_eyeballs::race_while_classified_send::<R, _, _, _, _>(
                            dial_addrs,
                            TransportKind::Quic,
                            observation
                                .as_ref()
                                .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                            || std::future::ready(Ok(())),
                            route_is_current,
                            |(), addr, started| async move {
                                let (cfg_override, meta) = make_1rtt_cfg()?;
                                let (candidate, ticket) = start().await?;
                                let connection = started
                                    .observe(shared.connect::<R>(
                                        ticket,
                                        addr,
                                        server_name,
                                        cfg_override,
                                    ))
                                    .await?;
                                Ok((connection, candidate, meta))
                            },
                            classify_quic_attempt,
                        )
                        .await
                    }
                    Endpoints::Exclusive(config) => {
                        crate::happy_eyeballs::race_while_classified_send::<R, _, _, _, _>(
                            dial_addrs,
                            TransportKind::Quic,
                            observation
                                .as_ref()
                                .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                            start,
                            route_is_current,
                            |(candidate, ticket), addr, started| async move {
                                let (cfg_override, meta) = make_1rtt_cfg()?;
                                let connection = started
                                    .observe(config.connect::<R>(
                                        ticket,
                                        addr,
                                        server_name,
                                        cfg_override,
                                    ))
                                    .await?;
                                Ok((connection, candidate, meta))
                            },
                            classify_quic_attempt,
                        )
                        .await
                    }
                };
                match raced {
                    Ok(Some(((connection, candidate, meta), addr))) => {
                        active_zero_rtt = meta;
                        Ok(Some(((connection, candidate), addr)))
                    }
                    Ok(None) => Ok(None),
                    Err(error) => Err(error),
                }
            }
        };
        finalize_h3_connection::<R, SendMode>(
            connected,
            dials,
            member.is_some(),
            route_is_current,
            target.deadline,
            endpoints.max_field_section_size(),
            retain_peer_chain,
            active_zero_rtt,
            observation,
            on_quic_complete,
        )
        .await
    }

    /// Thread-local (`LocalMode`) counterpart to [`connect_h3_addrs`] for
    /// completion-based runtimes such as `CompioRuntime`.
    pub(crate) async fn connect_h3_addrs_local<'a, R: RuntimeLocal>(
        endpoints: &'a LocalEndpoints,
        dials: &'a mut DialCandidates<PooledConnection<BoxBodyLocal>>,
        active: &'a mut ActiveReservation<BoxBodyLocal>,
        target: DialTarget<'a, impl Fn() -> bool + 'a>,
        retain_peer_chain: bool,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce(),
    ) -> Result<Option<H3Acquisition<BoxBodyLocal>>, AioductError> {
        let mut on_quic_complete = Some(on_quic_complete);
        let mut call_on_quic_complete = move || {
            if let Some(callback) = on_quic_complete.take() {
                callback();
            }
        };
        let target_erased = DialTarget {
            addrs: target.addrs,
            server_name: target.server_name,
            is_current: &target.is_current as &dyn Fn() -> bool,
            deadline: target.deadline,
            zero_rtt_key: target.zero_rtt_key,
            allow_zero_rtt: target.allow_zero_rtt,
        };
        connect_h3_addrs_local_erased::<R>(
            endpoints,
            dials,
            active,
            target_erased,
            retain_peer_chain,
            observation,
            &mut call_on_quic_complete,
        )
        .await
    }

    async fn connect_h3_addrs_local_erased<'a, 'cb, R: RuntimeLocal>(
        endpoints: &'a LocalEndpoints,
        dials: &'a mut DialCandidates<PooledConnection<BoxBodyLocal>>,
        active: &'a mut ActiveReservation<BoxBodyLocal>,
        target: DialTarget<'a, &'cb dyn Fn() -> bool>,
        retain_peer_chain: bool,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: &'cb mut dyn FnMut(),
    ) -> Result<Option<H3Acquisition<BoxBodyLocal>>, AioductError> {
        let route_is_current = target.is_current;
        if let Err(error) = validate_sni_for_host(endpoints.sni_enabled(), target.server_name) {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            return Err(error);
        }
        let member = dials.member_address();
        if let Some(addr) = member
            && !target
                .addrs
                .iter()
                .any(|&peer| canonical_address(peer) == addr)
        {
            dials.release_unstarted();
            return Ok(None);
        }
        let addrs = match h3_candidate_addrs_for_families(endpoints.families(), target.addrs) {
            Ok(addrs) => addrs,
            Err(_) if !route_is_current() => {
                dials.release_unstarted();
                return Ok(None);
            }
            Err(error) => {
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };

        if let Some(observation) = observation.as_ref() {
            observation.emit_establishment_phase_started(
                crate::observer::ConnectionEstablishmentPhase::QuicConnect,
            );
        }
        let server_name = target.server_name;
        let zero_rtt_cfg = endpoints.zero_rtt_config();
        let mut active_zero_rtt: Option<ActiveZeroRtt> = None;
        let connected = if member.is_some() {
            let allow_0rtt_once = std::cell::Cell::new(target.allow_zero_rtt);
            let connect = |ticket, addr: SocketAddr| {
                let allow_0rtt = allow_0rtt_once.replace(false);
                let zcfg = zero_rtt_cfg.cloned();
                async move {
                    target.deadline.check()?;
                    match plan_member_dial(zcfg, server_name, addr, allow_0rtt)? {
                        MemberDialPlan::ZeroRtt {
                            cfg,
                            store,
                            key,
                            conn_gen,
                            remembered_settings,
                        } => {
                            let outcome = match endpoints {
                                LocalEndpoints::Shared(shared) => {
                                    shared
                                        .connect_0rtt::<R>(ticket, addr, server_name, cfg)
                                        .await?
                                }
                                LocalEndpoints::Exclusive(config) => {
                                    config
                                        .connect_0rtt::<R>(ticket, addr, server_name, cfg)
                                        .await?
                                }
                            };
                            Ok(match outcome {
                                handshake::ConnectedQuicHandshake::ZeroRtt {
                                    connection,
                                    accepted,
                                } => (
                                    connection,
                                    Some(ActiveZeroRtt {
                                        store,
                                        key,
                                        conn_gen,
                                        active: Some((remembered_settings, accepted)),
                                    }),
                                ),
                                handshake::ConnectedQuicHandshake::OneRtt(connection) => (
                                    connection,
                                    Some(ActiveZeroRtt {
                                        store,
                                        key,
                                        conn_gen,
                                        active: None,
                                    }),
                                ),
                            })
                        }
                        MemberDialPlan::OneRtt { cfg, meta } => {
                            let connection = match endpoints {
                                LocalEndpoints::Shared(shared) => {
                                    shared.connect::<R>(ticket, addr, server_name, cfg).await?
                                }
                                LocalEndpoints::Exclusive(config) => {
                                    config.connect::<R>(ticket, addr, server_name, cfg).await?
                                }
                            };
                            Ok((connection, meta))
                        }
                    }
                }
            };
            let outcome = {
                let race = dials.race_quic_local::<R, _, _>(
                    active,
                    &addrs,
                    route_is_current,
                    observation
                        .as_ref()
                        .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                    connect,
                    target.deadline,
                );
                pin!(race).await
            };
            match outcome {
                Ok(BalancedDial::Connected((handshake, zrtt), candidate, addr)) => {
                    active_zero_rtt = zrtt;
                    Ok(Some(((handshake, candidate), addr)))
                }
                Ok(BalancedDial::Reuse(sender)) => {
                    target.deadline.check()?;
                    return Ok(Some(H3Acquisition::Reuse(*sender)));
                }
                Ok(BalancedDial::Reroute) => {
                    dials.release_unstarted();
                    return Ok(None);
                }
                Err(error) => Err(error),
            }
        } else {
            let start = || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
                R::spawn_local(observe.run());
                Ok::<_, io::Error>((candidate, ticket))
            };
            let mut fallback_addrs: Option<Vec<SocketAddr>> = None;
            let mut single_0rtt_result: Option<
                Result<Option<ConnectedQuic<LocalMode>>, AioductError>,
            > = None;

            if target.allow_zero_rtt
                && let (Some(zcfg), Some(zkey)) = (zero_rtt_cfg, target.zero_rtt_key.as_ref())
                && let Some(dial_info) = zcfg.store.lookup_for_dial(zkey)
            {
                let chosen = dial_info
                    .last_addr
                    .filter(|addr| addrs.contains(addr))
                    .unwrap_or(addrs[0]);
                if !route_is_current() {
                    dials.release_unstarted();
                    return Ok(None);
                }
                target.deadline.check()?;
                let (cfg, conn_gen) =
                    zcfg.client_config(zkey.clone(), Some(dial_info.ticket_gen))?;
                let attempt = async {
                    let (candidate, ticket) = start().await?;
                    let outcome = match endpoints {
                        LocalEndpoints::Shared(shared) => {
                            shared
                                .connect_0rtt::<R>(ticket, chosen, server_name, cfg)
                                .await?
                        }
                        LocalEndpoints::Exclusive(config) => {
                            config
                                .connect_0rtt::<R>(ticket, chosen, server_name, cfg)
                                .await?
                        }
                    };
                    Ok::<_, AioductError>((outcome, candidate))
                }
                .await;
                match attempt {
                    Ok((
                        handshake::ConnectedQuicHandshake::ZeroRtt {
                            connection,
                            accepted,
                        },
                        candidate,
                    )) => {
                        active_zero_rtt = Some(ActiveZeroRtt {
                            store: Arc::clone(&zcfg.store),
                            key: zkey.clone(),
                            conn_gen,
                            active: Some((dial_info.remembered_settings, accepted)),
                        });
                        single_0rtt_result = Some(Ok(Some(((connection, candidate), chosen))));
                    }
                    Ok((handshake::ConnectedQuicHandshake::OneRtt(connection), candidate)) => {
                        active_zero_rtt = Some(ActiveZeroRtt {
                            store: Arc::clone(&zcfg.store),
                            key: zkey.clone(),
                            conn_gen,
                            active: None,
                        });
                        single_0rtt_result = Some(Ok(Some(((connection, candidate), chosen))));
                    }
                    Err(error) => {
                        zcfg.store.clear_last_addr(zkey);
                        let remaining: Vec<SocketAddr> =
                            addrs.iter().copied().filter(|&a| a != chosen).collect();
                        if handshake::is_candidate_retryable(&error) && !remaining.is_empty() {
                            fallback_addrs = Some(remaining);
                        } else {
                            single_0rtt_result = Some(Err(error));
                        }
                    }
                }
            }

            if let Some(result) = single_0rtt_result {
                result
            } else {
                let dial_addrs: &[SocketAddr] = fallback_addrs.as_deref().unwrap_or(&addrs);
                let zkey_ref = target.zero_rtt_key.as_ref();
                let make_1rtt_cfg = || -> Result<
                    (Option<quinn_proto::ClientConfig>, Option<ActiveZeroRtt>),
                    AioductError,
                > {
                    match (zero_rtt_cfg, zkey_ref) {
                        (Some(zcfg), Some(zkey)) => {
                            let (cfg, conn_gen) = zcfg.client_config(zkey.clone(), None)?;
                            Ok((
                                Some(cfg),
                                Some(ActiveZeroRtt {
                                    store: Arc::clone(&zcfg.store),
                                    key: zkey.clone(),
                                    conn_gen,
                                    active: None,
                                }),
                            ))
                        }
                        _ => Ok((None, None)),
                    }
                };
                let raced = match endpoints {
                    LocalEndpoints::Shared(shared) => {
                        crate::happy_eyeballs::race_while_classified::<R, _, _, _, _>(
                            dial_addrs,
                            TransportKind::Quic,
                            observation
                                .as_ref()
                                .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                            || std::future::ready(Ok(())),
                            route_is_current,
                            |(), addr, started| async move {
                                let (cfg_override, meta) = make_1rtt_cfg()?;
                                let (candidate, ticket) = start().await?;
                                let connection = started
                                    .observe(shared.connect::<R>(
                                        ticket,
                                        addr,
                                        server_name,
                                        cfg_override,
                                    ))
                                    .await?;
                                Ok((connection, candidate, meta))
                            },
                            classify_quic_attempt,
                        )
                        .await
                    }
                    LocalEndpoints::Exclusive(config) => {
                        crate::happy_eyeballs::race_while_classified::<R, _, _, _, _>(
                            dial_addrs,
                            TransportKind::Quic,
                            observation
                                .as_ref()
                                .map(|o| o as &dyn crate::observer::ConnectAttemptObserver),
                            start,
                            route_is_current,
                            |(candidate, ticket), addr, started| async move {
                                let (cfg_override, meta) = make_1rtt_cfg()?;
                                let connection = started
                                    .observe(config.connect::<R>(
                                        ticket,
                                        addr,
                                        server_name,
                                        cfg_override,
                                    ))
                                    .await?;
                                Ok((connection, candidate, meta))
                            },
                            classify_quic_attempt,
                        )
                        .await
                    }
                };
                match raced {
                    Ok(Some(((connection, candidate, meta), addr))) => {
                        active_zero_rtt = meta;
                        Ok(Some(((connection, candidate), addr)))
                    }
                    Ok(None) => Ok(None),
                    Err(error) => Err(error),
                }
            }
        };
        finalize_h3_connection::<R, LocalMode>(
            connected,
            dials,
            member.is_some(),
            route_is_current,
            target.deadline,
            endpoints.max_field_section_size(),
            retain_peer_chain,
            active_zero_rtt,
            observation,
            on_quic_complete,
        )
        .await
    }

    fn classify_quic_attempt<T>(error: AioductError) -> crate::happy_eyeballs::Attempt<T> {
        if handshake::is_candidate_retryable(&error) {
            crate::happy_eyeballs::Attempt::RetryableFailure(error)
        } else {
            crate::happy_eyeballs::Attempt::Fatal(error)
        }
    }

    type ConnectedQuic<M> = (
        (
            lifecycle::HandshakeGuard<<M as H3TransportMode>::QuicConn>,
            crate::pool::Candidate<PooledConnection<<M as crate::mode::sealed::Sealed>::BoxBody>>,
        ),
        SocketAddr,
    );

    struct ActiveZeroRtt {
        store: Arc<ZeroRttStore>,
        key: ZeroRttKey,
        conn_gen: u64,
        active: Option<(
            crate::h3_proto::settings::PeerSettings,
            crate::quic::QuicZeroRttAccepted,
        )>,
    }

    enum MemberDialPlan {
        ZeroRtt {
            cfg: quinn_proto::ClientConfig,
            store: Arc<ZeroRttStore>,
            key: ZeroRttKey,
            conn_gen: u64,
            remembered_settings: crate::h3_proto::settings::PeerSettings,
        },
        OneRtt {
            cfg: Option<quinn_proto::ClientConfig>,
            meta: Option<ActiveZeroRtt>,
        },
    }

    fn plan_member_dial(
        zcfg: Option<endpoint::ZeroRttEndpointConfig>,
        server_name: &str,
        addr: SocketAddr,
        allow_0rtt: bool,
    ) -> Result<MemberDialPlan, AioductError> {
        let Some(zcfg) = zcfg else {
            return Ok(MemberDialPlan::OneRtt {
                cfg: None,
                meta: None,
            });
        };
        let key = ZeroRttKey::new(server_name, &addr.ip().to_string(), addr.port());
        let dial_info = allow_0rtt
            .then(|| zcfg.store.lookup_for_dial(&key))
            .flatten();
        let (cfg, conn_gen) =
            zcfg.client_config(key.clone(), dial_info.map(|info| info.ticket_gen))?;
        Ok(match dial_info {
            Some(info) => MemberDialPlan::ZeroRtt {
                cfg,
                store: zcfg.store,
                key,
                conn_gen,
                remembered_settings: info.remembered_settings,
            },
            None => MemberDialPlan::OneRtt {
                cfg: Some(cfg),
                meta: Some(ActiveZeroRtt {
                    store: zcfg.store,
                    key,
                    conn_gen,
                    active: None,
                }),
            },
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared post-QUIC HTTP/3 setup and publication across SendMode and LocalMode"
    )]
    async fn finalize_h3_connection<R: RuntimeCompletion, M: H3TransportMode>(
        connected: Result<Option<ConnectedQuic<M>>, AioductError>,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        is_member: bool,
        route_is_current: impl Fn() -> bool,
        deadline: DispatchDeadline,
        max_field_section_size: u64,
        retain_peer_chain: bool,
        active_zero_rtt: Option<ActiveZeroRtt>,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce(),
    ) -> Result<Option<H3Acquisition<M::BoxBody>>, AioductError> {
        let ((handshake, candidate), addr) = match connected {
            Ok(Some(connected)) => connected,
            Ok(None) => {
                dials.release_unstarted();
                return Ok(None);
            }
            Err(error) => {
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };
        on_quic_complete();
        if let Some(observation) = observation.as_ref() {
            observation.emit_establishment_phase_completed(
                crate::observer::ConnectionEstablishmentPhase::QuicConnect,
            );
        }
        let is_zero_rtt = active_zero_rtt
            .as_ref()
            .is_some_and(|info| info.active.is_some());
        let zero_rtt_meta = active_zero_rtt
            .as_ref()
            .map(|info| (Arc::clone(&info.store), info.key.clone()));
        let zero_rtt_driver_cfg = active_zero_rtt.map(|info| connection::ZeroRttDriverConfig {
            store: info.store,
            key: info.key,
            conn_gen: info.conn_gen,
            remote_addr: addr,
            active: info.active,
        });

        let (tls_info, peer_chain) = if is_zero_rtt {
            // Defer `tls_info` and `peer_chain` publication until 1-RTT
            // confirmation completes.
            (None, None)
        } else {
            let peer_certs =
                lifecycle::AsQuicConnection::as_quic(&handshake.connection).peer_certificates();
            let leaf_cert = peer_certs
                .as_deref()
                .and_then(|chain| chain.first())
                .map(|cert| cert.as_ref().to_vec());
            let tls_info = Some(Arc::new(crate::tls::TlsInfo::from_quic(leaf_cert)));
            let peer_chain = if retain_peer_chain {
                peer_certs.map(Arc::from)
            } else {
                None
            };
            (tls_info, peer_chain)
        };
        // Ordinary Alt-Svc freshness only governs the start of a dial. A managed
        // route must also survive H3 setup and the final observer callback.
        let route_lost = || is_member && !route_is_current();
        // As for TCP handshakes, let the membership race borrow the pinned
        // setup future instead of moving its full state through each wrapper.
        let id = candidate.physical_id();
        let clock = dials.clock_for_runtime::<R>();
        let result = {
            let setup = pin!(prepare_h3_with_group_and_zero_rtt::<M>(
                handshake,
                observation,
                candidate.group(),
                max_field_section_size,
                clock,
                clock.now(),
                zero_rtt_driver_cfg,
            ));
            let mut setup = pin!(dials.while_current::<R, _>(id, deadline, setup));
            poll_fn(|cx| {
                if route_lost() {
                    Poll::Ready(None)
                } else {
                    setup.as_mut().poll(cx)
                }
            })
            .await
        };
        if let Some(result) = result {
            let mut prepared = result
                .inspect_err(|error| dials.quic_setup_failed(id, error))
                .map_err(|error| error.with_remote_addr(addr))?;
            if route_lost() {
                drop(prepared);
                drop(candidate);
                return Ok(None);
            }
            // Setup and observation callbacks may complete in one long poll.
            // Check again before claiming the first exchange or publishing a sender.
            if let Err(error) = deadline.check() {
                let error = error.with_remote_addr(addr);
                prepared.pooled.metrics.observe_establishment_failed(&error);
                drop(prepared);
                drop(candidate);
                return Err(error);
            }
            prepared.pooled.tls_info = tls_info;
            prepared.pooled.peer_chain = peer_chain;
            prepared.pooled.remote_addr = Some(addr);
            // Attaching claims the first exchange under the publication lock.
            // Only activate the driver and emit `Established` after `attach()`
            // succeeds so withdrawn or mismatched setups close cleanly with
            // `H3_NO_ERROR` and never fabricate a `QuicDriver::Stopped` failure.
            if candidate.attach(&mut prepared.pooled) {
                match prepared.activate() {
                    Ok(Some(pooled)) => {
                        if is_zero_rtt && let Some((zero_rtt_store, zero_rtt_key)) = zero_rtt_meta {
                            return Ok(Some(H3Acquisition::FreshZeroRtt(Box::new(
                                FreshZeroRttH3 {
                                    pooled,
                                    retain_peer_chain,
                                    zero_rtt_key,
                                    zero_rtt_store,
                                },
                            ))));
                        }
                        return Ok(Some(H3Acquisition::Fresh(pooled)));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        dials.quic_setup_failed(id, &error);
                        return Err(error.with_remote_addr(addr));
                    }
                }
            }
        } else {
            drop(candidate);
        }
        if is_member && route_is_current() {
            dials.release_withdrawn(id).await;
        }
        Ok(None)
    }

    fn h3_candidate_addrs_for_families<'a>(
        (ipv4, ipv6): (bool, bool),
        addrs: &'a [SocketAddr],
    ) -> Result<Cow<'a, [SocketAddr]>, AioductError> {
        // Borrow the route when it needs neither filtering nor normalization.
        if !addrs.is_empty()
            && addrs.iter().all(|&addr| {
                (if addr.is_ipv4() { ipv4 } else { ipv6 }) && transport_addr(addr) == addr
            })
        {
            return Ok(Cow::Borrowed(addrs));
        }
        let filtered = filter_h3_addrs(addrs, ipv4, ipv6);
        if filtered.is_empty() {
            return Err(AioductError::Io(crate::error::IoError::new(
                io::ErrorKind::AddrNotAvailable,
                "no compatible HTTP/3 addresses found",
            )));
        }
        Ok(Cow::Owned(filtered))
    }

    pub(crate) fn transport_addr(addr: SocketAddr) -> SocketAddr {
        if let SocketAddr::V6(v6) = addr
            && let Some(v4) = v6.ip().to_ipv4_mapped()
        {
            return (v4, v6.port()).into();
        }
        // Keep the flow info and scope ID of native IPv6 addresses.
        addr
    }

    fn filter_h3_addrs(addrs: &[SocketAddr], ipv4: bool, ipv6: bool) -> Vec<SocketAddr> {
        addrs
            .iter()
            .copied()
            .map(transport_addr)
            .filter(|addr| if addr.is_ipv4() { ipv4 } else { ipv6 })
            .collect()
    }

    fn ensure_h3_alpn(config: Arc<rustls::ClientConfig>) -> Arc<rustls::ClientConfig> {
        //= references/rfc/rfc9001.txt#section-8.1
        //# Unless another mechanism is used for agreeing on an application
        //# protocol, endpoints MUST use ALPN for this purpose.
        let mut config = (*config).clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        // Keep the baseline QUIC ClientConfig 1-RTT-only and isolated from any
        // TCP TLS ClientSessionStore (RFC 9001 §4.6). 0-RTT dials override
        // this config with a per-endpoint QUIC-only ZeroRttStore session store.
        config.enable_early_data = false;
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn quic_client_config(
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Result<quinn_proto::ClientConfig, AioductError> {
        quic_client_config_parts(tls_config, None).map(|(cfg, _, _)| cfg)
    }

    fn quic_client_config_parts(
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: Option<&crate::http3::Http3Config>,
    ) -> Result<
        (
            quinn_proto::ClientConfig,
            Arc<rustls::ClientConfig>,
            Arc<quinn_proto::TransportConfig>,
        ),
        AioductError,
    > {
        let mut transport_config = quinn_proto::TransportConfig::default();
        match h3_config {
            Some(config) => config.apply(&mut transport_config)?,
            None => {
                transport_config
                    .keep_alive_interval(Some(crate::http3::DEFAULT_KEEP_ALIVE_INTERVAL));
            }
        }
        let transport_config = Arc::new(transport_config);

        let tls_config = ensure_h3_alpn(tls_config);
        let quic_config =
            quinn_proto::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&tls_config))
                .map_err(|e| {
                    AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                        message: e.to_string(),
                    })
                })?;

        let mut client_config = quinn_proto::ClientConfig::new(Arc::new(quic_config));
        client_config.transport_config(Arc::clone(&transport_config));

        Ok((client_config, tls_config, transport_config))
    }

    #[cfg(test)]
    mod tests {
        use std::sync::{Arc, Mutex};

        use crate::observer::{
            ConnectionObservation, ConnectionObservationEvent, Interest, NoopRequestObservation,
            Observer, RequestInfo,
        };
        use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

        use super::*;

        fn make_rustls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
            let mut config =
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .expect("configured rustls provider does not support the default TLS versions")
                    .with_root_certificates(rustls::RootCertStore::from_iter(
                        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                    ))
                    .with_no_client_auth();
            config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            Arc::new(config)
        }

        #[test]
        fn ensure_h3_alpn_restricts_quic_alpn_to_h3_only() {
            //= references/rfc/rfc9001.txt#section-8.1
            //= type=test
            //# Unless another mechanism is used for agreeing on an application
            //# protocol, endpoints MUST use ALPN for this purpose.
            for input in [
                &[b"h2".as_slice(), b"http/1.1".as_slice()][..],
                &[b"h3".as_slice(), b"h2".as_slice()][..],
                &[b"h2".as_slice(), b"h3".as_slice(), b"http/1.1".as_slice()][..],
                &[][..],
            ] {
                let config = make_rustls_config(input);
                let result = ensure_h3_alpn(config);
                assert_eq!(result.alpn_protocols, vec![b"h3".to_vec()]);
                assert!(!result.enable_early_data);
                assert_eq!(
                    format!("{:?}", result.resumption),
                    format!("{:?}", rustls::client::Resumption::disabled())
                );
            }
        }

        #[test]
        fn ensure_h3_alpn_clones_and_isolates_resumption_even_when_already_h3_only() {
            let config = make_rustls_config(&[b"h3"]);
            let original_ptr = Arc::as_ptr(&config);
            let result = ensure_h3_alpn(config);
            // Always clone so baseline QUIC never shares a TCP TLS
            // ClientSessionStore (RFC 9001 §4.6).
            assert_ne!(Arc::as_ptr(&result), original_ptr);
            assert_eq!(result.alpn_protocols, vec![b"h3".to_vec()]);
            assert!(!result.enable_early_data);
            assert_eq!(
                format!("{:?}", result.resumption),
                format!("{:?}", rustls::client::Resumption::disabled())
            );
        }

        #[test]
        fn ensure_h3_alpn_disables_early_data_on_custom_tls_config() {
            let mut base = (*make_rustls_config(&[b"h3"])).clone();
            base.enable_early_data = true;
            let config = Arc::new(base);
            let original_ptr = Arc::as_ptr(&config);
            let result = ensure_h3_alpn(config);
            assert_ne!(Arc::as_ptr(&result), original_ptr);
            assert_eq!(result.alpn_protocols, vec![b"h3".to_vec()]);
            assert!(!result.enable_early_data);
            assert_eq!(
                format!("{:?}", result.resumption),
                format!("{:?}", rustls::client::Resumption::disabled())
            );
        }

        #[test]
        fn candidates_keep_resolver_order_and_ipv6_scope() {
            let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let mapped: SocketAddr = "[::ffff:127.0.0.2]:8443".parse().unwrap();
            let v6 = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 12, 7).into();
            let native: SocketAddr = "127.0.0.2:8443".parse().unwrap();
            let input = [v6, mapped, v4];
            assert_eq!(filter_h3_addrs(&input, true, true), [v6, native, v4]);
            assert_eq!(filter_h3_addrs(&input, true, false), [native, v4]);
            assert_eq!(filter_h3_addrs(&input, false, true), [v6]);
            assert!(filter_h3_addrs(&[v4], false, true).is_empty());
            assert!(filter_h3_addrs(&[], true, true).is_empty());
        }

        #[tokio::test]
        async fn shared_endpoints_bind_at_build_and_clones_share_both_sockets() {
            let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
                .http3(crate::Http3Mode::Strict)
                .build()
                .unwrap();
            let cloned = client.clone();
            assert!(Arc::ptr_eq(&cloned.inner, &client.inner));
            let Some(Endpoints::Shared(endpoints)) = client.inner.h3_endpoint.as_ref() else {
                unreachable!()
            };
            for ip in [
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            ] {
                // A single-stack host can only have an endpoint for its supported family.
                if std::net::UdpSocket::bind((ip, 0)).is_ok() {
                    let local = endpoints
                        .for_addr((ip, 443).into())
                        .unwrap()
                        .local_addr()
                        .unwrap();
                    assert_eq!(local.ip(), ip);
                    assert_ne!(local.port(), 0);
                }
            }
        }

        #[cfg(feature = "tokio")]
        #[test]
        fn tokio_runtime_shared_endpoints_bind_eagerly_and_attach_lazily_outside_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "test must run outside any Tokio runtime context"
            );
            let tls = make_rustls_config(&[b"h3"]);

            // Shared endpoints (`finite == false`) eagerly bind OS UDP sockets
            // and defer Tokio reactor attachment + `EndpointDriver` spawning to
            // the first dial, so building succeeds outside Tokio.
            let endpoints = Endpoints::new::<crate::runtime::TokioRuntime>(
                Arc::clone(&tls),
                Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                false,
            )
            .expect("shared TokioRuntime HTTP/3 endpoint must bind eagerly outside Tokio");
            assert_eq!(endpoints.families(), (true, false));
            let Endpoints::Shared(shared) = &endpoints else {
                unreachable!()
            };
            assert!(
                !shared.is_attached(true),
                "build must not eagerly attach Tokio socket or spawn EndpointDriver"
            );

            // Attempting to attach outside Tokio fails cleanly with Unsupported
            // without panicking and preserves the pre-bound socket for later.
            let Err(out_of_rt) = shared.for_addr((std::net::Ipv4Addr::LOCALHOST, 443).into())
            else {
                panic!("for_addr outside Tokio must fail cleanly");
            };
            assert!(
                matches!(out_of_rt, AioductError::Io(ref err) if err.kind() == std::io::ErrorKind::Unsupported),
                "expected Unsupported Io error outside Tokio runtime, got {out_of_rt:?}"
            );
            assert!(
                !shared.is_attached(true),
                "out-of-runtime failure must preserve pending pre-bound socket"
            );

            // Missing family still reports AddrNotAvailable immediately.
            let Err(missing_v6) = shared.for_addr((std::net::Ipv6Addr::LOCALHOST, 443).into())
            else {
                panic!("IPv6 must be unavailable on IPv4-bound shared endpoint");
            };
            assert!(
                matches!(missing_v6, AioductError::Io(ref err) if err.kind() == std::io::ErrorKind::AddrNotAvailable),
                "expected AddrNotAvailable for IPv6, got {missing_v6:?}"
            );

            // Once inside a Tokio runtime, the first `for_addr` lazily attaches
            // the pre-bound socket and reuses it across subsequent calls.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let ep1 = shared
                    .for_addr((std::net::Ipv4Addr::LOCALHOST, 443).into())
                    .expect("lazy attach must succeed inside Tokio runtime");
                assert!(shared.is_attached(true));
                let local1 = ep1.local_addr().unwrap();
                assert_eq!(local1.ip(), IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                assert_ne!(local1.port(), 0);

                let ep2 = shared
                    .for_addr((std::net::Ipv4Addr::LOCALHOST, 443).into())
                    .expect("subsequent for_addr must return attached endpoint");
                assert_eq!(ep2.local_addr().unwrap(), local1);
            });

            // Exclusive endpoints (`finite == true`) also build outside Tokio
            // and fail cleanly on `connect()` outside Tokio without leaking the
            // dial ticket receipt.
            let exclusive =
                Endpoints::new::<crate::runtime::TokioRuntime>(tls, None, true).unwrap();
            let Endpoints::Exclusive(config) = exclusive else {
                unreachable!()
            };
            let (ticket, receipt) = crate::runtime::transport::DialTicket::new();
            let mut connect = std::pin::pin!(config.connect::<crate::runtime::TokioRuntime>(
                ticket,
                (std::net::Ipv4Addr::LOCALHOST, 443).into(),
                "localhost",
                None,
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let err = match std::future::Future::poll(connect.as_mut(), &mut cx) {
                std::task::Poll::Ready(Err(err)) => err,
                std::task::Poll::Ready(Ok(_)) => {
                    panic!("expected Unsupported outside Tokio, got Ok")
                }
                std::task::Poll::Pending => {
                    panic!("expected immediate Unsupported outside Tokio, got Pending")
                }
            };
            assert!(
                matches!(err, AioductError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::Unsupported),
                "expected Unsupported Io error on exclusive connect outside Tokio, got {err:?}"
            );
            let mut disposed = std::pin::pin!(receipt.disposed());
            assert!(
                matches!(
                    std::future::Future::poll(disposed.as_mut(), &mut cx),
                    std::task::Poll::Ready(Ok(()))
                ),
                "failed out-of-runtime exclusive connect must release dial receipt immediately"
            );
        }

        #[cfg(feature = "smol")]
        #[tokio::test(start_paused = true)]
        async fn smol_runtime_uses_smol_clock_and_binds_cleanly_inside_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_ok(),
                "test must run inside an active Tokio runtime context"
            );
            let smol_rt: Arc<dyn crate::quic::QuicRuntime> =
                Arc::new(crate::quic::RuntimePollQuic::<crate::runtime::SmolRuntime>::new());
            let smol_t0 = smol_rt.now();
            let tokio_clock_t0 = tokio::time::Instant::now();
            #[cfg(feature = "tokio")]
            let tokio_rt: Arc<dyn crate::quic::QuicRuntime> =
                Arc::new(crate::quic::RuntimePollQuic::<crate::runtime::TokioRuntime>::new());
            #[cfg(feature = "tokio")]
            let tokio_t0 = tokio_rt.now();

            // Advance paused Tokio clock ahead of wall clock so paused Tokio time
            // diverges measurably from `SmolRuntime::now()`.
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            assert!(
                tokio_clock_t0.elapsed() >= std::time::Duration::from_secs(30),
                "paused Tokio clock must have advanced"
            );
            #[cfg(feature = "tokio")]
            assert!(
                tokio_rt.now().saturating_duration_since(tokio_t0)
                    >= std::time::Duration::from_secs(30),
                "TokioRuntime's QuicRuntime must track paused Tokio time"
            );
            assert!(
                smol_rt.now().saturating_duration_since(smol_t0)
                    < std::time::Duration::from_secs(5),
                "SmolRuntime's QuicRuntime must not inherit ambient paused Tokio time"
            );

            let tls = make_rustls_config(&[b"h3"]);
            let exclusive =
                Endpoints::new::<crate::runtime::SmolRuntime>(Arc::clone(&tls), None, true)
                    .unwrap();
            assert!(matches!(exclusive, Endpoints::Exclusive(_)));

            let shared = Endpoints::new::<crate::runtime::SmolRuntime>(tls, None, false).unwrap();
            let Endpoints::Shared(endpoints) = shared else {
                unreachable!()
            };
            assert!(
                endpoints.for_addr("127.0.0.1:443".parse().unwrap()).is_ok()
                    || endpoints.for_addr("[::1]:443".parse().unwrap()).is_ok(),
                "shared SmolRuntime HTTP/3 endpoint must bind cleanly inside a Tokio runtime"
            );
        }

        #[test]
        fn custom_poll_runtime_selects_runtime_native_quic_adapter_without_ambient_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "test must run outside any Tokio runtime context"
            );
            crate::runtime::fake::FakeRuntime::enter(|rt| {
                let runtime: Arc<dyn crate::quic::QuicRuntime> =
                    Arc::new(crate::quic::RuntimePollQuic::<
                        crate::runtime::fake::FakeRuntime,
                    >::new());
                let t0 = runtime.now();
                rt.advance(std::time::Duration::from_secs(5));
                assert_eq!(
                    runtime.now().saturating_duration_since(t0),
                    std::time::Duration::from_secs(5)
                );
            });
        }

        #[test]
        fn custom_local_runtime_selects_runtime_native_quic_adapter() {
            crate::runtime::fake::FakeLocalRuntime::enter(|rt| {
                let runtime: Rc<dyn crate::quic::LocalQuicRuntime> =
                    Rc::new(crate::quic::RuntimeLocalQuic::<
                        crate::runtime::fake::FakeLocalRuntime,
                    >::new());
                let t0 = runtime.now();
                rt.advance(std::time::Duration::from_secs(5));
                assert_eq!(
                    runtime.now().saturating_duration_since(t0),
                    std::time::Duration::from_secs(5)
                );
            });
        }

        #[tokio::test]
        async fn prepared_h3_connection_retired_or_cancelled_before_activate_closes_with_h3_no_error()
         {
            #[derive(Clone, Default)]
            struct RecordingConnObs {
                events: Arc<Mutex<Vec<&'static str>>>,
            }

            impl ConnectionObservation for RecordingConnObs {
                fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
                    let label = match event {
                        ConnectionObservationEvent::EstablishmentFailed { .. } => "failed",
                        ConnectionObservationEvent::Established { .. } => "established",
                        ConnectionObservationEvent::Closed { .. } => "closed",
                        _ => return,
                    };
                    self.events.lock().unwrap().push(label);
                }
            }

            struct RecordingObserver(RecordingConnObs);

            impl Observer for RecordingObserver {
                type Context = ();
                type Observation = NoopRequestObservation;
                type ConnectionObservation = RecordingConnObs;

                fn begin(
                    &self,
                    _: RequestInfo<'_>,
                    _: Option<()>,
                ) -> (Interest, Self::Observation) {
                    (Interest::EMPTY, NoopRequestObservation)
                }

                fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                    (
                        Interest::CONNECTION_LIFECYCLE | Interest::CONNECTION_ESTABLISHMENT,
                        self.0.clone(),
                    )
                }
            }

            for retired_by_pool in [true, false] {
                let endpoint = super::super::test_peer::endpoint::<DevPollRuntime>(16, 16);
                let addr = endpoint.local_addr().unwrap();
                let connecting = endpoint.connect(addr, "localhost").unwrap();
                let (client_conn, peer_conn) =
                    tokio::join!(super::super::finish_connect(connecting), async {
                        endpoint.accept().await.unwrap().await.unwrap()
                    });
                let client_conn = client_conn.unwrap();

                let events = Arc::new(Mutex::new(Vec::new()));
                let observer = RecordingObserver(RecordingConnObs {
                    events: Arc::clone(&events),
                });
                let observation = ConnectionObservationOwner::new(&observer);
                let tasks = TaskGroup::default();
                let clock = MonoClock::for_runtime::<DevPollRuntime>();
                let prepared = prepare_h3_with_group::<SendMode>(
                    lifecycle::HandshakeGuard::new(client_conn),
                    observation,
                    tasks.clone(),
                    crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                    clock,
                    clock.now(),
                )
                .await
                .unwrap();

                // Before activate(), no Established or Closed event may be emitted.
                assert!(events.lock().unwrap().is_empty());

                if retired_by_pool {
                    tasks.retire();
                    let activated = prepared.activate().unwrap();
                    assert!(activated.is_none());
                    assert!(
                        events.lock().unwrap().is_empty(),
                        "pool retirement before activate must emit neither Established nor Closed: {:?}",
                        events.lock().unwrap()
                    );
                } else {
                    tasks.close();
                    let err = match prepared.activate() {
                        Ok(_) => panic!("cancelled group must fail activate"),
                        Err(err) => err,
                    };
                    assert!(matches!(
                        err.http_protocol(),
                        Some(crate::HttpProtocolError::QuicDriver {
                            kind: crate::QuicDriverErrorKind::Stopped,
                            ..
                        })
                    ));
                    assert_eq!(*events.lock().unwrap(), vec!["failed"]);
                }

                let peer_close =
                    tokio::time::timeout(std::time::Duration::from_secs(5), peer_conn.closed())
                        .await
                        .unwrap();
                assert!(
                    matches!(
                        peer_close,
                        quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                            error_code,
                            ..
                        }) if error_code.into_inner() == crate::HttpProtocolError::H3_NO_ERROR
                    ),
                    "expected clean H3_NO_ERROR (0x100) peer close, got {peer_close:?}"
                );
            }
        }

        #[tokio::test]
        async fn scheduler_retirement_of_non_member_candidate_marks_pool_retired_and_rejects_attach()
         {
            let pool = crate::pool::ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>();
            let key =
                crate::pool::PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
            let (dials, _active) = pool.shared_h3_dials(&key);
            let (candidate, _ticket, observe) = dials.start::<DevPollRuntime>().await.unwrap();
            tokio::spawn(observe.run());
            let group = candidate.group();

            // Retiring the physical slot through the pool scheduler must mark
            // the candidate's TaskGroup as retired_by_pool() and prevent
            // Candidate::attach() from succeeding even for non-members.
            let physical_id = candidate.physical_id();
            pool.retire_physical_for_test(physical_id);
            drop(dials);
            assert!(group.is_closing());
            assert!(
                group.retired_by_pool(),
                "scheduler teardown must retire TaskGroup with CloseReason::PoolRetirement"
            );

            let endpoint = super::super::test_peer::endpoint::<DevPollRuntime>(16, 16);
            let addr = endpoint.local_addr().unwrap();
            let connecting = endpoint.connect(addr, "localhost").unwrap();
            let (client_conn, peer_conn) =
                tokio::join!(super::super::finish_connect(connecting), async {
                    endpoint.accept().await.unwrap().await.unwrap()
                });
            let clock = pool.clock();
            let mut prepared = prepare_h3_with_group::<SendMode>(
                lifecycle::HandshakeGuard::new(client_conn.unwrap()),
                None,
                group,
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                pool.now(),
            )
            .await
            .unwrap();
            assert!(
                !candidate.attach(&mut prepared.pooled),
                "non-member Candidate::attach must reject a closing/retired candidate"
            );
            // Even if retirement races after attach, activate() returns Ok(None)
            // because scheduler teardown uses TaskGroup::retire().
            assert!(prepared.activate().unwrap().is_none());
            let peer_close =
                tokio::time::timeout(std::time::Duration::from_secs(5), peer_conn.closed())
                    .await
                    .unwrap();
            assert!(
                matches!(
                    peer_close,
                    quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                        error_code,
                        ..
                    }) if error_code.into_inner() == crate::HttpProtocolError::H3_NO_ERROR
                ),
                "expected clean H3_NO_ERROR (0x100) peer close, got {peer_close:?}"
            );
        }

        #[tokio::test]
        async fn pool_retirement_before_driver_poll_drains_buffered_goaway() {
            let endpoint = super::super::test_peer::endpoint::<DevPollRuntime>(16, 16);
            let addr = endpoint.local_addr().unwrap();
            let connecting = endpoint.connect(addr, "localhost").unwrap();
            let (client_conn, peer_conn) =
                tokio::join!(super::super::finish_connect(connecting), async {
                    endpoint.accept().await.unwrap().await.unwrap()
                });
            let client_conn = client_conn.unwrap();
            let client_probe = client_conn.clone();

            let group = TaskGroup::default();
            let clock = MonoClock::for_runtime::<DevPollRuntime>();
            let prepared = prepare_h3_with_group::<SendMode>(
                lifecycle::HandshakeGuard::new(client_conn),
                None,
                group.clone(),
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                clock.now(),
            )
            .await
            .unwrap();

            // Buffer peer SETTINGS + GOAWAY(4) in the QUIC driver BEFORE
            // activating the H3 supervisor, then retire the TaskGroup
            // immediately before the attached supervisor gets its first poll.
            let mut ctrl = peer_conn.open_uni().await.unwrap();
            ctrl.write_all(&[0x00, 0x04, 0x00, 0x07, 0x01, 0x04])
                .await
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while client_probe.stats().frame_rx.stream == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            let pooled = prepared.activate().unwrap().unwrap();
            let crate::pool::HttpConnection::H3(h3) = &pooled.conn else {
                unreachable!()
            };
            group.retire();
            tokio::time::timeout(std::time::Duration::from_secs(5), group.drained())
                .await
                .unwrap();
            assert_eq!(
                h3.admission.goaway_id(),
                Some(4),
                "cancelling H3ClientDriver on pool retirement must still drain buffered GOAWAY"
            );
            assert!(
                h3.admission.is_closed(),
                "cancelling H3ClientDriver must also transition Admission to closed"
            );
            // Local H3_NO_ERROR (pool_retired) must promote excluded streams
            // (>= 4) to Http3GoAway(4) while keeping stream 0 Ambiguous.
            let ctx4 = super::super::request::ExchangeFailureContext {
                stream_id: Some(4),
                admission: &h3.admission,
                control_sync: &h3.control_sync,
                lifecycle: &h3.lifecycle.core,
            };
            let promoted = ctx4
                .finish_send_failure::<BoxBodySend>(
                    super::super::request::H3Operation::ReceiveResponse,
                    AioductError::HttpProtocol(lifecycle::pool_retired()),
                    false,
                )
                .await
                .into_error();
            assert_eq!(
                super::super::replay_evidence(&promoted),
                Some(super::super::H3ReplayEvidence::ProvenUnprocessed)
            );
            assert_eq!(
                promoted
                    .http_protocol()
                    .and_then(crate::HttpProtocolError::h3_last_stream_id),
                Some(4)
            );
            drop(client_probe);
            drop(pooled);
            drop(ctrl);
        }

        #[tokio::test]
        async fn local_close_preserved_and_admission_closed_on_driver_finalization() {
            let endpoint = super::super::test_peer::endpoint::<DevPollRuntime>(16, 16);
            let addr = endpoint.local_addr().unwrap();
            let connecting = endpoint.connect(addr, "localhost").unwrap();
            let (client_conn, _peer_conn) =
                tokio::join!(super::super::finish_connect(connecting), async {
                    endpoint.accept().await.unwrap().await.unwrap()
                });
            let group = TaskGroup::default();
            let clock = MonoClock::for_runtime::<DevPollRuntime>();
            let prepared = prepare_h3_with_group::<SendMode>(
                lifecycle::HandshakeGuard::new(client_conn.unwrap()),
                None,
                group.clone(),
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                clock.now(),
            )
            .await
            .unwrap();
            let pooled = prepared.activate().unwrap().unwrap();
            let crate::pool::HttpConnection::H3(h3) = &pooled.conn else {
                unreachable!()
            };
            let raw_sender = h3.send_request.clone_raw().unwrap();
            let admission_closed = h3.admission_closed();

            // Simulate a request stream recording a local H3_FRAME_ERROR close
            // right before pool retirement cancels the driver without polling it.
            raw_sender.record_local_protocol_close_for_test(
                crate::h3_proto::error::H3ConnectionClose::frame_error("truncated DATA"),
            );
            group.retire();
            tokio::time::timeout(std::time::Duration::from_secs(5), group.drained())
                .await
                .unwrap();
            // Admission must transition to Terminal so admission_closed() never hangs.
            tokio::time::timeout(std::time::Duration::from_secs(5), admission_closed)
                .await
                .unwrap();
            assert!(h3.admission.is_closed());
            // Lifecycle must preserve H3_FRAME_ERROR instead of downgrading to
            // QuicClosed::LocallyClosed or Local H3_NO_ERROR (pool_retired).
            let cause = h3.lifecycle.cause().expect("lifecycle cause must be set");
            assert_eq!(
                cause.h3_error_code(),
                Some(crate::HttpProtocolError::H3_FRAME_ERROR),
                "expected preserved local H3_FRAME_ERROR, got {cause:?}"
            );
            drop(raw_sender);
            drop(pooled);
        }

        #[tokio::test]
        async fn activate_after_normal_quic_drain_preserves_peer_h3_version_fallback() {
            let endpoint = super::super::test_peer::endpoint::<DevPollRuntime>(16, 16);
            let addr = endpoint.local_addr().unwrap();
            let connecting = endpoint.connect(addr, "localhost").unwrap();
            let (client_conn, peer_conn) =
                tokio::join!(super::super::finish_connect(connecting), async {
                    endpoint.accept().await.unwrap().await.unwrap()
                });
            let client_conn = client_conn.unwrap();
            let quic_driver = client_conn.driver().clone();

            let group = TaskGroup::default();
            let clock = MonoClock::for_runtime::<DevPollRuntime>();
            let prepared = prepare_h3_with_group::<SendMode>(
                lifecycle::HandshakeGuard::new(client_conn),
                None,
                group.clone(),
                crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                clock,
                clock.now(),
            )
            .await
            .unwrap();

            // Peer closes with H3_VERSION_FALLBACK and the QUIC ConnectionDriver
            // drains cleanly BEFORE `prepared.activate()` attaches the H3 driver.
            peer_conn.close(
                quinn_proto::VarInt::from_u32(crate::HttpProtocolError::H3_VERSION_FALLBACK as u32),
                b"use h2",
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), quic_driver.disposed())
                .await
                .unwrap();

            let pooled = prepared.activate().unwrap().unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), group.drained())
                .await
                .unwrap();
            let crate::pool::HttpConnection::H3(h3) = &pooled.conn else {
                unreachable!()
            };
            let cause = h3.lifecycle.cause().expect("lifecycle cause must be set");
            assert_eq!(
                cause.h3_error_code(),
                Some(crate::HttpProtocolError::H3_VERSION_FALLBACK),
                "attaching H3 supervisor to an already-drained QUIC driver must preserve peer H3_VERSION_FALLBACK, got {cause:?}"
            );
            assert_eq!(
                super::super::replay_evidence(&AioductError::HttpProtocol(cause)),
                Some(super::super::H3ReplayEvidence::VersionFallback)
            );
        }
    }

    #[cfg(all(test, feature = "smol"))]
    mod smol_tests {
        use std::time::Duration;

        use bytes::Bytes;
        use http::StatusCode;

        use super::*;

        fn raw_qpack_status_200_and_body(body: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            // HEADERS(0x01) len=3: RIC=0, Base=0, :status 200 (0xd9)
            out.extend_from_slice(&[0x01, 0x03, 0x00, 0x00, 0xd9]);
            let (hdr, hdr_len) =
                crate::h3_proto::frame::encode_data_header(body.len() as u64).unwrap();
            out.extend_from_slice(&hdr[..hdr_len]);
            out.extend_from_slice(body);
            out
        }

        #[test]
        fn smol_client_replays_non_idempotent_post_excluded_by_h3_goaway_and_observes_settings() {
            smol::block_on(async {
                let server_ep =
                    super::super::test_peer::endpoint::<crate::runtime::SmolRuntime>(16, 16);
                let addr = server_ep.local_addr().unwrap();

                // Verify `H3Connection::wait_peer_settings` works identically under `smol`.
                let client_connect = server_ep.connect(addr, "localhost").unwrap();
                let (client_conn, server_conn) =
                    futures_util::future::join(finish_connect(client_connect), async {
                        server_ep.accept().await.unwrap().await.unwrap()
                    })
                    .await;
                let mut ctrl = server_conn.open_uni().await.unwrap();
                ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                let clock = MonoClock::for_runtime::<crate::runtime::SmolRuntime>();
                let prepared = prepare_h3_with_group::<SendMode>(
                    lifecycle::HandshakeGuard::new(client_conn.unwrap()),
                    None,
                    TaskGroup::default(),
                    crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
                    clock,
                    clock.now(),
                )
                .await
                .unwrap();
                let pooled = prepared.activate().unwrap().unwrap();
                let crate::pool::HttpConnection::H3(h3_conn) = &pooled.conn else {
                    unreachable!()
                };
                h3_conn.wait_peer_settings().await;
                drop(pooled);
                drop(ctrl);
                server_conn.close(quinn_proto::VarInt::from_u32(0x100), b"done");

                // End-to-end SmolClient non-idempotent POST replay on coalesced GOAWAY(4).
                let server = smol::spawn(async move {
                    let conn1 = server_ep.accept().await.unwrap().await.unwrap();
                    let mut ctrl1 = conn1.open_uni().await.unwrap();
                    ctrl1.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

                    let (mut s0, mut r0) = conn1.accept_bi().await.unwrap();
                    assert_eq!(u64::from(r0.id()), 0);
                    let _ = r0.read_to_end(4096).await;
                    s0.write_all(&raw_qpack_status_200_and_body(b"warm"))
                        .await
                        .unwrap();
                    s0.finish().unwrap();

                    let (mut s4, mut r4) = conn1.accept_bi().await.unwrap();
                    assert_eq!(u64::from(r4.id()), 4);
                    let _ = r4.read_to_end(4096).await;
                    let tx_before = conn1.stats().frame_tx.stream;
                    ctrl1.write_all(&[0x07, 0x01, 0x04]).await.unwrap();
                    s4.reset(quinn_proto::VarInt::from_u32(0x10c)).unwrap();
                    while conn1.stats().frame_tx.stream == tx_before {
                        smol::future::yield_now().await;
                    }
                    conn1.close(quinn_proto::VarInt::from_u32(0x100), b"draining");
                    drop(ctrl1);

                    let conn2 = server_ep.accept().await.unwrap().await.unwrap();
                    let mut ctrl2 = conn2.open_uni().await.unwrap();
                    ctrl2.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                    let (mut s2, mut r2) = conn2.accept_bi().await.unwrap();
                    assert_eq!(u64::from(r2.id()), 0);
                    let payload = r2.read_to_end(4096).await.unwrap();
                    assert!(payload.windows(7).any(|w| w == b"payload"));
                    s2.write_all(&raw_qpack_status_200_and_body(b"smol-replayed"))
                        .await
                        .unwrap();
                    s2.finish().unwrap();
                    let _ = conn2.closed().await;
                    drop(ctrl2);
                });

                let client = crate::SmolClient::builder()
                    .resolve("localhost", addr)
                    .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
                    .http3(crate::Http3Mode::Strict)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();

                let warm = client
                    .get(&format!("https://localhost:{}/warm", addr.port()))
                    .unwrap()
                    .send()
                    .await
                    .unwrap();
                assert_eq!(warm.text().await.unwrap(), "warm");

                let post = client
                    .post(&format!("https://localhost:{}/submit", addr.port()))
                    .unwrap()
                    .body(Bytes::from_static(b"payload"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(post.status(), StatusCode::OK);
                assert_eq!(post.text().await.unwrap(), "smol-replayed");
                drop(client);
                server.await;
            });
        }
    }
}
