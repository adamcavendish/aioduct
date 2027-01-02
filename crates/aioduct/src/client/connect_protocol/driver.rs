use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "rustls")]
use std::time::Duration;

use hyper::client::conn::http1;

use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::error::AioductError;
use crate::h2_proto::settings::LocalSettings;
use crate::h2_transport::{
    ErasedRuntimeH2ClockLocal, ErasedRuntimeH2ClockSend, H2Clock, H2Driver, MetricsAttachOutcome,
    handshake_with_clock_instance,
};
use crate::http2::Http2Config;
use crate::io::{PollRead, PollWrite};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
#[cfg(feature = "rustls")]
use crate::observer::ConnectionEstablishmentPhase;
use crate::observer::transport::TransportObservation;
use crate::observer::{AcquisitionPhases, ConnectionObservationOwner};
use crate::pool::{H2Body, PooledConnection, ProtocolHint};
use crate::runtime::hyper_io::HyperIo;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::time::MonoClock;
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
#[cfg(feature = "rustls")]
use crate::tls::{RustlsConnector, TlsError, TlsStream};
use crate::upgrade::LocalH1Handoff;

use super::super::HttpEngineInner;
use super::super::dyn_io::{DynIoLocal, DynIoSend};
use super::super::h2_peer_settings::{CONFIRMATION_TIMEOUT, H2PeerSettingsRequirement};
#[cfg(not(feature = "rustls"))]
use super::tls_feature_missing_error;
#[cfg(feature = "rustls")]
use super::{
    CompletedTlsHandshake, NegotiatedTlsProtocol, PeerChainCapture, attach_tls_metadata,
    finish_tls_handshake, peer_chain_capture_policy, prepare_tls_connector,
};

fn fail_establishment(
    observation: Option<&ConnectionObservationOwner>,
    error: AioductError,
) -> AioductError {
    if let Some(observation) = observation {
        observation.establishment_failed(&error);
    }
    error
}

async fn fail_group_establishment(
    group: &TaskGroup,
    observation: Option<&ConnectionObservationOwner>,
    error: AioductError,
) -> AioductError {
    group.close();
    group.drained().await;
    fail_establishment(observation, error)
}

#[cfg(feature = "rustls")]
fn prepare_tls_connector_observed(
    tls: Option<&RustlsConnector>,
    protocol_hint: ProtocolHint,
    observation: Option<&ConnectionObservationOwner>,
) -> Result<RustlsConnector, AioductError> {
    prepare_tls_connector(tls, protocol_hint)
        .map_err(|error| fail_establishment(observation, error))
}

#[cfg(feature = "rustls")]
fn finish_tls_handshake_observed<S>(
    tls_stream: &TlsStream<S>,
    host: &str,
    protocol_hint: ProtocolHint,
    tls_duration: Duration,
    peer_chain_capture: PeerChainCapture,
    observation: Option<&ConnectionObservationOwner>,
) -> Result<CompletedTlsHandshake, AioductError> {
    let completed = finish_tls_handshake(
        tls_stream,
        host,
        protocol_hint,
        tls_duration,
        peer_chain_capture,
    )
    .map_err(|error| fail_establishment(observation, error))?;
    if let Some(observation) = observation {
        observation.emit_establishment_phase_completed(ConnectionEstablishmentPhase::TlsHandshake);
    }
    Ok(completed)
}

#[cfg(not(feature = "rustls"))]
fn tls_feature_missing_observed(observation: Option<&ConnectionObservationOwner>) -> AioductError {
    fail_establishment(observation, tls_feature_missing_error())
}

fn mark_h1_established<B>(
    pooled: &mut PooledConnection<B>,
    transport: Option<&TransportObservation>,
) {
    pooled.observe_established();
    if let Some(transport) = transport {
        transport.established();
    }
}

type SendTaskFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type LocalTaskFuture = Pin<Box<dyn Future<Output = ()>>>;

fn spawn_send_boxed<R: RuntimePoll>(fut: SendTaskFuture) {
    R::spawn_send(fut);
}

fn spawn_local_boxed<R: RuntimeLocal>(fut: LocalTaskFuture) {
    R::spawn_local(fut);
}

/// Private mode-only protocol operations independent of runtime `R` and
/// transport stream `S` so HTTP/1, HTTP/2, and TLS handshake drivers compile
/// once per execution mode (`SendMode` / `LocalMode`).
trait ProtocolMode: ExecutionMode {
    type DynIo: PollRead + PollWrite + Unpin + 'static;
    type SpawnFuture: Future<Output = ()> + 'static;
    type H2Clock: H2Clock + Copy + 'static;

    fn attach_observation(stream: &mut Self::DynIo, transport: TransportObservation);

    #[cfg(feature = "rustls")]
    fn wrap_tls_io(stream: TlsStream<Self::DynIo>) -> Self::DynIo;

    fn spawn_h1(
        pooled: &mut PooledConnection<Self::BoxBody>,
        conn: http1::Connection<HyperIo<Self::DynIo>, Self::BoxBody>,
        transport: Option<TransportObservation>,
        group: &TaskGroup,
        spawn: fn(Self::SpawnFuture),
    );

    fn spawn_h2(
        driver: H2Driver<Self::H2Clock, Self::DynIo, H2Body<Self::BoxBody>>,
        group: &TaskGroup,
        spawn: fn(Self::SpawnFuture),
    );
}

impl ProtocolMode for SendMode {
    type DynIo = DynIoSend;
    type SpawnFuture = SendTaskFuture;
    type H2Clock = ErasedRuntimeH2ClockSend;

    #[inline]
    fn attach_observation(stream: &mut Self::DynIo, transport: TransportObservation) {
        stream.attach_observation(transport);
    }

    #[cfg(feature = "rustls")]
    #[inline]
    fn wrap_tls_io(stream: TlsStream<Self::DynIo>) -> Self::DynIo {
        DynIoSend::new(stream)
    }

    fn spawn_h1(
        pooled: &mut PooledConnection<BoxBodySend>,
        conn: http1::Connection<HyperIo<DynIoSend>, BoxBodySend>,
        transport: Option<TransportObservation>,
        group: &TaskGroup,
        spawn: fn(SendTaskFuture),
    ) {
        mark_h1_established(pooled, transport.as_ref());
        let driver = group.track(async move {
            let error = conn.with_upgrades().await.err().map(AioductError::from);
            if let Some(transport) = transport {
                transport.driver_ended(error);
            }
        });
        if let Some(driver) = driver {
            spawn(Box::pin(driver));
        }
    }

    fn spawn_h2(
        driver: H2Driver<ErasedRuntimeH2ClockSend, DynIoSend, H2Body<BoxBodySend>>,
        group: &TaskGroup,
        spawn: fn(SendTaskFuture),
    ) {
        if let Some(driver) = group.track(driver) {
            spawn(Box::pin(driver));
        }
    }
}

impl ProtocolMode for LocalMode {
    type DynIo = DynIoLocal;
    type SpawnFuture = LocalTaskFuture;
    type H2Clock = ErasedRuntimeH2ClockLocal;

    #[inline]
    fn attach_observation(stream: &mut Self::DynIo, transport: TransportObservation) {
        stream.attach_observation(transport);
    }

    #[cfg(feature = "rustls")]
    #[inline]
    fn wrap_tls_io(stream: TlsStream<Self::DynIo>) -> Self::DynIo {
        DynIoLocal::new(stream)
    }

    fn spawn_h1(
        pooled: &mut PooledConnection<BoxBodyLocal>,
        conn: http1::Connection<HyperIo<DynIoLocal>, BoxBodyLocal>,
        transport: Option<TransportObservation>,
        group: &TaskGroup,
        spawn: fn(LocalTaskFuture),
    ) {
        let handoff = LocalH1Handoff::default();
        pooled.local_h1_handoff = Some(handoff.clone());
        mark_h1_established(pooled, transport.as_ref());
        let driver = group.track(async move {
            match conn.without_shutdown().await {
                Ok(parts) => {
                    if let Some(transport) = transport {
                        transport.driver_ended(None);
                    }
                    handoff.deliver(parts).await;
                }
                Err(error) => {
                    if let Some(transport) = transport {
                        transport.driver_ended(Some(AioductError::from(error)));
                    }
                }
            }
        });
        if let Some(driver) = driver {
            spawn(Box::pin(driver));
        }
    }

    fn spawn_h2(
        driver: H2Driver<ErasedRuntimeH2ClockLocal, DynIoLocal, H2Body<BoxBodyLocal>>,
        group: &TaskGroup,
        spawn: fn(LocalTaskFuture),
    ) {
        if let Some(driver) = group.track(driver) {
            spawn(Box::pin(driver));
        }
    }
}

struct ProtocolRuntime<'a, M: ProtocolMode> {
    clock: &'a MonoClock,
    make_h2_clock: fn(MonoClock) -> M::H2Clock,
    spawn: fn(M::SpawnFuture),
    // Tie `Send`/`Sync` auto-traits to `M::H2Clock` so `ProtocolRuntime<'_, SendMode>`
    // is `Send + Sync` while `ProtocolRuntime<'_, LocalMode>` stays `!Send + !Sync`.
    _mode: PhantomData<M::H2Clock>,
}

impl<M: ProtocolMode> Clone for ProtocolRuntime<'_, M> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: ProtocolMode> Copy for ProtocolRuntime<'_, M> {}

async fn connect_h1_erased<M: ProtocolMode>(
    mut stream: M::DynIo,
    observation: Option<ConnectionObservationOwner>,
    group: TaskGroup,
    clock: &MonoClock,
    spawn: fn(M::SpawnFuture),
) -> Result<PooledConnection<M::BoxBody>, AioductError> {
    let transport = observation.as_ref().and_then(TransportObservation::new);
    if let Some(transport) = transport.as_ref() {
        M::attach_observation(&mut stream, transport.clone());
    }
    let close_guard = group.close_on_drop();
    // TODO(#810): Remove HyperIo wrapper once native h1_transport replaces hyper::client::conn::http1.
    let (sender, conn) = match http1::handshake(HyperIo::new(stream)).await {
        Ok(value) => value,
        Err(error) => {
            return Err(fail_group_establishment(&group, observation.as_ref(), error.into()).await);
        }
    };
    let mut pooled = PooledConnection::new_h1_with_observation(sender, observation, clock.now());
    M::spawn_h1(&mut pooled, conn, transport, &group, spawn);
    pooled.task_group = Some(group);
    close_guard.disarm();
    Ok(pooled)
}

async fn handshake_h2_erased<M: ProtocolMode>(
    http2: Option<&Http2Config>,
    stream: M::DynIo,
    observation: Option<ConnectionObservationOwner>,
    settings: H2PeerSettingsRequirement,
    group: TaskGroup,
    rt: ProtocolRuntime<'_, M>,
) -> Result<PooledConnection<M::BoxBody>, AioductError> {
    let ProtocolRuntime {
        clock,
        make_h2_clock,
        spawn,
        ..
    } = rt;
    let h2_clock = make_h2_clock(*clock);
    let close_guard = group.close_on_drop();
    let (sender, mut driver) =
        handshake_with_clock_instance(h2_clock, stream, LocalSettings::from_config(http2));
    if let Err(error) = driver.flush_initial_preface().await {
        drop(driver);
        return Err(fail_group_establishment(&group, observation.as_ref(), error).await);
    }

    let mut pooled = if settings.is_required() {
        let control = Arc::clone(sender.control());
        // Spawn the single-task driver before waiting on the peer SETTINGS
        // preface so frame observation timestamps advance on socket readiness
        // even when the caller is not actively polled. Lifecycle metrics stay
        // detached until the connection is confirmed and still open.
        M::spawn_h2(driver, &group, spawn);
        if let Err(error) = control
            .wait_preface_with_clock(&h2_clock, CONFIRMATION_TIMEOUT)
            .await
        {
            return Err(fail_group_establishment(&group, observation.as_ref(), error).await);
        }
        if !control.is_accepting() {
            return Err(fail_group_establishment(
                &group,
                observation.as_ref(),
                control.rejection_error(),
            )
            .await);
        }
        let mut pooled =
            PooledConnection::new_h2_with_observation(sender, observation, h2_clock.now());
        pooled.observe_established();
        match control.attach_metrics_or_take_natural_close(Arc::clone(&pooled.metrics)) {
            MetricsAttachOutcome::AttachedOpen => pooled,
            MetricsAttachOutcome::EmitClosed(natural_close_err) => {
                pooled.metrics.observe_closed(natural_close_err.clone());
                drop(pooled);
                group.close();
                group.drained().await;
                return Err(natural_close_err.unwrap_or_else(|| control.rejection_error()));
            }
            MetricsAttachOutcome::AlreadyCancelled => {
                drop(pooled);
                group.close();
                group.drained().await;
                return Err(control.rejection_error());
            }
        }
    } else {
        let mut pooled =
            PooledConnection::new_h2_with_observation(sender, observation, h2_clock.now());
        pooled.observe_established();
        driver.set_metrics(Arc::clone(&pooled.metrics));
        M::spawn_h2(driver, &group, spawn);
        pooled
    };
    pooled.task_group = Some(group);
    close_guard.disarm();
    Ok(pooled)
}

/// Bundled configuration for a single TLS + ALPN connection handshake.
#[cfg(feature = "rustls")]
pub(crate) struct TlsConnectRequest<'a> {
    tls: Option<&'a RustlsConnector>,
    connection_coalescing: bool,
    http2: Option<&'a Http2Config>,
    host: &'a str,
    protocol_hint: ProtocolHint,
}

#[cfg(feature = "rustls")]
async fn establish_tls_stream_erased<M: ProtocolMode>(
    req: &TlsConnectRequest<'_>,
    tcp_stream: M::DynIo,
    observation: Option<&ConnectionObservationOwner>,
    clock: &MonoClock,
) -> Result<(TlsStream<M::DynIo>, CompletedTlsHandshake), AioductError> {
    if let Some(observation) = observation {
        observation.emit_establishment_phase_started(ConnectionEstablishmentPhase::TlsHandshake);
    }

    #[cfg(feature = "tracing")]
    tracing::trace!(host = req.host, "tls.handshake.start");

    let tls_connector = prepare_tls_connector_observed(req.tls, req.protocol_hint, observation)?;

    let tls_start = clock.now();
    let tls_stream = tls_connector
        .connect_stream(req.host, tcp_stream)
        .await
        .map_err(|error| {
            #[cfg(feature = "tracing")]
            tracing::trace!(host = req.host, error = %error, "tls.handshake.error");
            fail_establishment(
                observation,
                AioductError::Tls(TlsError::from_handshake_io_error(&error)),
            )
        })?;

    let tls_duration = clock.now().saturating_duration_since(tls_start);

    let peer_chain_capture = peer_chain_capture_policy(req.connection_coalescing, req.tls);
    let completed = finish_tls_handshake_observed(
        &tls_stream,
        req.host,
        req.protocol_hint,
        tls_duration,
        peer_chain_capture,
        observation,
    )?;
    Ok((tls_stream, completed))
}

#[cfg(feature = "rustls")]
async fn finish_tls_protocol_erased<M: ProtocolMode>(
    http2: Option<&Http2Config>,
    completed: CompletedTlsHandshake,
    tls_stream: TlsStream<M::DynIo>,
    observation: Option<ConnectionObservationOwner>,
    group: TaskGroup,
    rt: ProtocolRuntime<'_, M>,
) -> Result<PooledConnection<M::BoxBody>, AioductError> {
    let erased = M::wrap_tls_io(tls_stream);
    let mut pooled = match completed.protocol {
        NegotiatedTlsProtocol::Http2 => {
            handshake_h2_erased::<M>(
                http2,
                erased,
                observation,
                H2PeerSettingsRequirement::NotRequired,
                group,
                rt,
            )
            .await?
        }
        NegotiatedTlsProtocol::Http1 => {
            connect_h1_erased::<M>(erased, observation, group, rt.clock, rt.spawn).await?
        }
    };
    attach_tls_metadata(&mut pooled, completed);
    Ok(pooled)
}

#[cfg(feature = "rustls")]
async fn connect_tls_erased<M: ProtocolMode>(
    req: TlsConnectRequest<'_>,
    tcp_stream: M::DynIo,
    observation: Option<ConnectionObservationOwner>,
    group: TaskGroup,
    rt: ProtocolRuntime<'_, M>,
    acquisition: Option<&mut AcquisitionPhases<'_>>,
) -> Result<PooledConnection<M::BoxBody>, AioductError> {
    let http2 = req.http2;
    let (tls_stream, completed) =
        establish_tls_stream_erased::<M>(&req, tcp_stream, observation.as_ref(), rt.clock).await?;
    if let Some(acquisition) = acquisition {
        acquisition.complete();
    }
    finish_tls_protocol_erased::<M>(http2, completed, tls_stream, observation, group, rt).await
}

#[cfg(all(test, feature = "rustls"))]
async fn connect_tls_erased_with_callback<M: ProtocolMode, F>(
    req: TlsConnectRequest<'_>,
    tcp_stream: M::DynIo,
    observation: Option<ConnectionObservationOwner>,
    group: TaskGroup,
    rt: ProtocolRuntime<'_, M>,
    on_tls_complete: F,
) -> Result<PooledConnection<M::BoxBody>, AioductError>
where
    F: FnOnce(&TlsStream<M::DynIo>, Duration),
{
    let http2 = req.http2;
    let (tls_stream, completed) =
        establish_tls_stream_erased::<M>(&req, tcp_stream, observation.as_ref(), rt.clock).await?;
    on_tls_complete(&tls_stream, completed.tls_duration);
    finish_tls_protocol_erased::<M>(http2, completed, tls_stream, observation, group, rt).await
}

/// Mode-specific HTTP/1, HTTP/2, and TLS protocol establishment hooks for
/// [`HttpEngineInner`].
///
/// Implemented for [`SendMode`] (`R: RuntimePoll`, `S: Send`) and
/// [`LocalMode`] (`R: RuntimeLocal`, `!Send` streams allowed).
pub(crate) trait ConnectProtocolMode<R: RuntimeCompletion, S>: ExecutionMode
where
    S: PollRead + PollWrite + Unpin + 'static,
{
    #[cfg(all(test, feature = "rustls"))]
    type TlsIo: PollRead + PollWrite + Unpin + 'static;

    fn handshake_h1_with_observation(
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>;

    fn handshake_h2_with_observation(
        http2: Option<&Http2Config>,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>;

    #[cfg(feature = "rustls")]
    fn connect_tls_with_observation<'a, 'b>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        acquisition: Option<&'a mut AcquisitionPhases<'b>>,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>;

    #[cfg(all(test, feature = "rustls"))]
    fn connect_tls_with_callback_for_test<'a, F>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        on_tls_complete: F,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>
    where
        F: FnOnce(&TlsStream<Self::TlsIo>, Duration);
}

impl<R, S> ConnectProtocolMode<R, S> for SendMode
where
    R: RuntimePoll,
    S: PollRead + PollWrite + Send + Unpin + 'static,
{
    #[cfg(all(test, feature = "rustls"))]
    type TlsIo = DynIoSend;

    #[inline]
    fn handshake_h1_with_observation(
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        connect_h1_erased::<Self>(
            DynIoSend::new(stream),
            observation,
            group,
            clock,
            spawn_send_boxed::<R>,
        )
    }

    #[inline]
    fn handshake_h2_with_observation(
        http2: Option<&Http2Config>,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        handshake_h2_erased::<Self>(
            http2,
            DynIoSend::new(stream),
            observation,
            settings,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockSend::new::<R>,
                spawn: spawn_send_boxed::<R>,
                _mode: PhantomData,
            },
        )
    }

    #[cfg(feature = "rustls")]
    #[inline]
    fn connect_tls_with_observation<'a, 'b>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        acquisition: Option<&'a mut AcquisitionPhases<'b>>,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        connect_tls_erased::<Self>(
            req,
            DynIoSend::new(tcp_stream),
            observation,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockSend::new::<R>,
                spawn: spawn_send_boxed::<R>,
                _mode: PhantomData,
            },
            acquisition,
        )
    }

    #[cfg(all(test, feature = "rustls"))]
    #[inline]
    fn connect_tls_with_callback_for_test<'a, F>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        on_tls_complete: F,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>
    where
        F: FnOnce(&TlsStream<Self::TlsIo>, Duration),
    {
        clock.assert_runtime::<R>();
        connect_tls_erased_with_callback::<Self, F>(
            req,
            DynIoSend::new(tcp_stream),
            observation,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockSend::new::<R>,
                spawn: spawn_send_boxed::<R>,
                _mode: PhantomData,
            },
            on_tls_complete,
        )
    }
}

impl<R, S> ConnectProtocolMode<R, S> for LocalMode
where
    R: RuntimeLocal,
    S: PollRead + PollWrite + Unpin + 'static,
{
    #[cfg(all(test, feature = "rustls"))]
    type TlsIo = DynIoLocal;

    #[inline]
    fn handshake_h1_with_observation(
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        connect_h1_erased::<Self>(
            DynIoLocal::new(stream),
            observation,
            group,
            clock,
            spawn_local_boxed::<R>,
        )
    }

    #[inline]
    fn handshake_h2_with_observation(
        http2: Option<&Http2Config>,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
        clock: &MonoClock,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        handshake_h2_erased::<Self>(
            http2,
            DynIoLocal::new(stream),
            observation,
            settings,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockLocal::new::<R>,
                spawn: spawn_local_boxed::<R>,
                _mode: PhantomData,
            },
        )
    }

    #[cfg(feature = "rustls")]
    #[inline]
    fn connect_tls_with_observation<'a, 'b>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        acquisition: Option<&'a mut AcquisitionPhases<'b>>,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> {
        clock.assert_runtime::<R>();
        connect_tls_erased::<Self>(
            req,
            DynIoLocal::new(tcp_stream),
            observation,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockLocal::new::<R>,
                spawn: spawn_local_boxed::<R>,
                _mode: PhantomData,
            },
            acquisition,
        )
    }

    #[cfg(all(test, feature = "rustls"))]
    #[inline]
    fn connect_tls_with_callback_for_test<'a, F>(
        req: TlsConnectRequest<'a>,
        tcp_stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        clock: &'a MonoClock,
        on_tls_complete: F,
    ) -> impl Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>
    where
        F: FnOnce(&TlsStream<Self::TlsIo>, Duration),
    {
        clock.assert_runtime::<R>();
        connect_tls_erased_with_callback::<Self, F>(
            req,
            DynIoLocal::new(tcp_stream),
            observation,
            group,
            ProtocolRuntime {
                clock,
                make_h2_clock: ErasedRuntimeH2ClockLocal::new::<R>,
                spawn: spawn_local_boxed::<R>,
                _mode: PhantomData,
            },
            on_tls_complete,
        )
    }
}

impl<R, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(in crate::client) fn begin_connection_observation(
        &self,
    ) -> Option<ConnectionObservationOwner> {
        self.connection_observer
            .as_deref()
            .and_then(|factory| factory.begin_connection(self.timing_precision))
    }
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    #[cfg(test)]
    pub(in crate::client) async fn connect_plaintext_with_hint<S>(
        &self,
        stream: S,
        force_h2c: bool,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.connect_plaintext_with_hint_observed(
            stream,
            force_h2c,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    #[cfg(any(test, all(unix, any(feature = "tokio", feature = "smol"))))]
    pub(in crate::client) async fn connect_plaintext_with_hint_observed<S>(
        &self,
        stream: S,
        force_h2c: bool,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        if force_h2c {
            self.connect_h2_prior_knowledge_with_observation(stream, observation, group)
                .await
        } else {
            self.connect_h1_with_observation(stream, observation, group)
                .await
        }
    }

    #[cfg(test)]
    pub(crate) async fn connect_h1<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.connect_h1_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    #[inline]
    pub(crate) fn connect_h1_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        M::handshake_h1_with_observation(stream, observation, group, &self.core.clock)
    }

    #[cfg(test)]
    pub(in crate::client) async fn connect_h2_prior_knowledge<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.connect_h2_prior_knowledge_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    #[cfg(any(
        test,
        all(feature = "__bench", feature = "tokio"),
        all(unix, any(feature = "tokio", feature = "smol"))
    ))]
    #[inline]
    pub(crate) fn connect_h2_prior_knowledge_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.handshake_h2(
            stream,
            observation,
            H2PeerSettingsRequirement::NotRequired,
            group,
        )
    }

    #[inline]
    pub(in crate::client) fn handshake_h2<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        M::handshake_h2_with_observation(
            self.core.http2.as_ref(),
            stream,
            observation,
            settings,
            group,
            &self.core.clock,
        )
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn connect_h2_prior_knowledge_confirmed_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.handshake_h2(
            stream,
            observation,
            H2PeerSettingsRequirement::Required,
            group,
        )
    }

    #[cfg(all(test, feature = "rustls"))]
    pub(in crate::client) async fn connect_tls<S>(
        &self,
        tcp_stream: S,
        host: &str,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        self.connect_tls_with_hint_observed_with_owner(
            tcp_stream,
            host,
            ProtocolHint::Auto,
            self.begin_connection_observation(),
            TaskGroup::default(),
            None,
        )
        .await
    }

    #[cfg(feature = "rustls")]
    #[inline]
    pub(in crate::client) fn connect_tls_with_hint_observed_with_owner<'a, 'b, S>(
        &'a self,
        tcp_stream: S,
        host: &'a str,
        protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        acquisition: Option<&'a mut AcquisitionPhases<'b>>,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        M::connect_tls_with_observation(
            TlsConnectRequest {
                tls: self.core.tls.as_ref(),
                connection_coalescing: self.core.connection_coalescing,
                http2: self.core.http2.as_ref(),
                host,
                protocol_hint,
            },
            tcp_stream,
            observation,
            group,
            &self.core.clock,
            acquisition,
        )
    }

    #[cfg(all(test, feature = "rustls"))]
    #[inline]
    fn connect_tls_with_callback_for_test<'a, S, F>(
        &'a self,
        tcp_stream: S,
        host: &'a str,
        protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        on_tls_complete: F,
    ) -> impl Future<Output = Result<PooledConnection<M::BoxBody>, AioductError>>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
        F: FnOnce(&TlsStream<M::TlsIo>, Duration),
    {
        M::connect_tls_with_callback_for_test(
            TlsConnectRequest {
                tls: self.core.tls.as_ref(),
                connection_coalescing: self.core.connection_coalescing,
                http2: self.core.http2.as_ref(),
                host,
                protocol_hint,
            },
            tcp_stream,
            observation,
            group,
            &self.core.clock,
            on_tls_complete,
        )
    }

    #[cfg(not(feature = "rustls"))]
    pub(in crate::client) async fn connect_tls_with_hint_observed_with_owner<'a, 'b, S>(
        &'a self,
        _tcp_stream: S,
        _host: &'a str,
        _protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        _group: TaskGroup,
        _acquisition: Option<&'a mut AcquisitionPhases<'b>>,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        S: PollRead + PollWrite + Unpin + 'static,
        M: ConnectProtocolMode<R, S>,
    {
        Err(tls_feature_missing_observed(observation.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::pin::pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use crate::error::AioductError;
    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
        NoopRequestObservation, Observer, RequestInfo,
    };
    use crate::runtime::task_group::TaskGroup;

    use super::{fail_establishment, fail_group_establishment};

    struct RecordingObserver {
        interest: Interest,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingObserver {
        fn new(interest: Interest) -> (Self, Arc<Mutex<Vec<String>>>) {
            let events = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    interest,
                    events: Arc::clone(&events),
                },
                events,
            )
        }

        fn establishment_owner() -> (ConnectionObservationOwner, Arc<Mutex<Vec<String>>>) {
            let (observer, events) = Self::new(Interest::CONNECTION_ESTABLISHMENT);
            let owner = ConnectionObservationOwner::new(&observer).unwrap();
            (owner, events)
        }
    }

    struct RecordingConnectionObservation {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl ConnectionObservation for RecordingConnectionObservation {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            let label = match event {
                ConnectionObservationEvent::PhaseStarted { phase, .. } => {
                    format!("started:{phase:?}")
                }
                ConnectionObservationEvent::PhaseCompleted { phase, .. } => {
                    format!("completed:{phase:?}")
                }
                ConnectionObservationEvent::EstablishmentFailed { error, .. } => {
                    format!("failed:{error}")
                }
                ConnectionObservationEvent::EstablishmentCancelled { .. } => "cancelled".to_owned(),
                ConnectionObservationEvent::Established {
                    connection,
                    version,
                    ..
                } => format!("established:{connection:?}:{version:?}"),
                ConnectionObservationEvent::Closed { error, .. } => match error {
                    Some(error) => format!("closed:err:{error}"),
                    None => "closed:ok".to_owned(),
                },
                ConnectionObservationEvent::Detached { .. } => "detached".to_owned(),
                other => format!("other:{other:?}"),
            };
            self.events.lock().unwrap().push(label);
        }
    }

    impl Observer for RecordingObserver {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = RecordingConnectionObservation;

        fn begin(
            &self,
            _request: RequestInfo<'_>,
            _context: Option<Self::Context>,
        ) -> (Interest, Self::Observation) {
            (Interest::default(), NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (
                self.interest,
                RecordingConnectionObservation {
                    events: Arc::clone(&self.events),
                },
            )
        }
    }

    #[test]
    fn fail_establishment_notifies_observer_and_returns_error() {
        let (obs, events) = RecordingObserver::establishment_owner();
        let err = fail_establishment(
            Some(&obs),
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "boom".to_owned(),
            }),
        );
        assert!(matches!(err, AioductError::Tls(_)));
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].starts_with("failed:") && recorded[0].contains("boom"));
    }

    #[test]
    fn fail_establishment_with_none_observer_passes_error_through() {
        let err = fail_establishment(
            None,
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "boom".to_owned(),
            }),
        );
        assert!(matches!(err, AioductError::Tls(_)));
    }

    #[test]
    fn fail_establishment_respects_connection_establishment_interest() {
        let (lifecycle_only, suppressed_events) =
            RecordingObserver::new(Interest::CONNECTION_LIFECYCLE);
        let suppressed = ConnectionObservationOwner::new(&lifecycle_only).unwrap();
        let _ = fail_establishment(
            Some(&suppressed),
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "suppressed".to_owned(),
            }),
        );
        assert!(suppressed_events.lock().unwrap().is_empty());
    }

    #[test]
    fn fail_group_establishment_drains_group_before_notifying_observer() {
        let mut cx = Context::from_waker(Waker::noop());
        let group = TaskGroup::default();
        let mut tracked = Box::pin(group.track(pending::<()>()).unwrap());
        let (obs, events) = RecordingObserver::establishment_owner();

        let mut fail_fut = pin!(fail_group_establishment(
            &group,
            Some(&obs),
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "handshake failed".to_owned(),
            }),
        ));
        assert!(fail_fut.as_mut().poll(&mut cx).is_pending());
        assert!(
            events.lock().unwrap().is_empty(),
            "establishment_failed must not fire until tracked tasks drain"
        );
        // Closing the group cancels tracked tasks on their next poll.
        assert!(tracked.as_mut().poll(&mut cx).is_ready());
        drop(tracked);

        let Poll::Ready(err) = fail_fut.as_mut().poll(&mut cx) else {
            panic!("fail_group_establishment should complete once group drains");
        };
        assert!(matches!(err, AioductError::Tls(_)));
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].starts_with("failed:") && recorded[0].contains("handshake failed"));

        let empty_group = TaskGroup::default();
        let mut no_obs_fut = pin!(fail_group_establishment(
            &empty_group,
            None,
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "no observer".to_owned(),
            }),
        ));
        assert!(matches!(
            no_obs_fut.as_mut().poll(&mut cx),
            Poll::Ready(AioductError::Tls(_))
        ));
    }

    #[cfg(not(feature = "rustls"))]
    #[test]
    fn tls_feature_missing_observed_notifies_observer_and_handles_none() {
        let (obs, events) = RecordingObserver::establishment_owner();
        let err = super::tls_feature_missing_observed(Some(&obs));
        assert!(matches!(err, AioductError::Tls(_)));
        assert!(err.to_string().contains("rustls"));
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].starts_with("failed:") && recorded[0].contains("rustls"));

        let err_none = super::tls_feature_missing_observed(None);
        assert!(matches!(err_none, AioductError::Tls(_)));
        assert!(err_none.to_string().contains("rustls"));
    }

    #[cfg(feature = "rustls")]
    mod tls {
        use std::time::Duration;

        use rcgen::generate_simple_self_signed;
        use rustls::pki_types::PrivateKeyDer;

        use crate::error::AioductError;
        use crate::observer::{ConnectionObservationOwner, Interest};
        use crate::pool::ProtocolHint;
        use crate::tls::RustlsConnector;

        use super::super::super::tests::tls::in_memory_tls_stream;
        use super::super::{
            NegotiatedTlsProtocol, PeerChainCapture, finish_tls_handshake_observed,
            prepare_tls_connector_observed,
        };
        use super::RecordingObserver;

        #[test]
        fn prepare_tls_connector_observed_notifies_on_missing_and_succeeds_quietly() {
            let (obs, events) = RecordingObserver::establishment_owner();
            let err = prepare_tls_connector_observed(None, ProtocolHint::Auto, Some(&obs))
                .err()
                .expect("missing connector must fail");
            assert!(matches!(err, AioductError::Tls(_)));
            let recorded = events.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert!(
                recorded[0].starts_with("failed:")
                    && recorded[0].contains("no TLS connector configured")
            );
            drop(recorded);

            assert!(prepare_tls_connector_observed(None, ProtocolHint::Auto, None).is_err());

            let (ok_obs, ok_events) = RecordingObserver::establishment_owner();
            let base = RustlsConnector::danger_accept_invalid_certs();
            assert!(
                prepare_tls_connector_observed(Some(&base), ProtocolHint::Http2, Some(&ok_obs))
                    .is_ok()
            );
            assert!(ok_events.lock().unwrap().is_empty());
        }

        #[test]
        fn finish_tls_handshake_observed_emits_phase_completed_or_failure_exclusively() {
            let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let cert = certified.cert.der().clone();
            let key_der = certified.signing_key.serialize_der();

            // 1. Success on H2, H1, and no-ALPN emits PhaseCompleted(TlsHandshake) only.
            for (client_alpn, server_alpn, hint, expected_proto) in [
                (
                    &[b"h2".as_slice(), b"http/1.1".as_slice()][..],
                    &[b"h2".as_slice()][..],
                    ProtocolHint::Auto,
                    NegotiatedTlsProtocol::Http2,
                ),
                (
                    &[b"http/1.1".as_slice()][..],
                    &[b"http/1.1".as_slice()][..],
                    ProtocolHint::Auto,
                    NegotiatedTlsProtocol::Http1,
                ),
                (
                    &[b"http/1.1".as_slice()][..],
                    &[][..],
                    ProtocolHint::Auto,
                    NegotiatedTlsProtocol::Http1,
                ),
            ] {
                let stream = in_memory_tls_stream(
                    &cert,
                    PrivateKeyDer::Pkcs8(key_der.clone().into()),
                    client_alpn,
                    server_alpn,
                );
                let (obs, events) = RecordingObserver::establishment_owner();
                let completed = finish_tls_handshake_observed(
                    &stream,
                    "localhost",
                    hint,
                    Duration::from_millis(5),
                    PeerChainCapture::Skip,
                    Some(&obs),
                )
                .expect("TLS handshake completion must succeed");
                assert_eq!(completed.protocol, expected_proto);
                assert_eq!(*events.lock().unwrap(), vec!["completed:TlsHandshake"]);

                // None observation succeeds identically.
                assert!(
                    finish_tls_handshake_observed(
                        &stream,
                        "localhost",
                        hint,
                        Duration::from_millis(5),
                        PeerChainCapture::Skip,
                        None,
                    )
                    .is_ok()
                );

                // Non-establishment interest suppresses PhaseCompleted(TlsHandshake).
                let (lifecycle_only, suppressed_events) =
                    RecordingObserver::new(Interest::CONNECTION_LIFECYCLE);
                let suppressed = ConnectionObservationOwner::new(&lifecycle_only).unwrap();
                assert!(
                    finish_tls_handshake_observed(
                        &stream,
                        "localhost",
                        hint,
                        Duration::from_millis(5),
                        PeerChainCapture::Skip,
                        Some(&suppressed),
                    )
                    .is_ok()
                );
                assert!(suppressed_events.lock().unwrap().is_empty());
            }

            // 2. Required H2 rejected (peer negotiated HTTP/1.1) emits EstablishmentFailed
            //    without PhaseCompleted(TlsHandshake).
            let h1_stream = in_memory_tls_stream(
                &cert,
                PrivateKeyDer::Pkcs8(key_der.clone().into()),
                &[b"http/1.1"],
                &[b"http/1.1"],
            );
            let (obs, events) = RecordingObserver::establishment_owner();
            let err = finish_tls_handshake_observed(
                &h1_stream,
                "localhost",
                ProtocolHint::Http2,
                Duration::from_millis(5),
                PeerChainCapture::Skip,
                Some(&obs),
            )
            .err()
            .expect("required H2 mismatch must fail");
            assert!(matches!(err, AioductError::Unsupported(_)));
            let recorded = events.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert!(recorded[0].starts_with("failed:") && recorded[0].contains("HTTP/2"));
            drop(recorded);

            // 3. Unknown ALPN emits EstablishmentFailed without PhaseCompleted(TlsHandshake).
            let unknown_stream = in_memory_tls_stream(
                &cert,
                PrivateKeyDer::Pkcs8(key_der.into()),
                &[b"spdy/3.1"],
                &[b"spdy/3.1"],
            );
            let (obs, events) = RecordingObserver::establishment_owner();
            let err = finish_tls_handshake_observed(
                &unknown_stream,
                "localhost",
                ProtocolHint::Auto,
                Duration::from_millis(5),
                PeerChainCapture::Skip,
                Some(&obs),
            )
            .err()
            .expect("unknown ALPN must fail");
            assert!(matches!(err, AioductError::Unsupported(_)));
            let recorded = events.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert!(recorded[0].starts_with("failed:") && recorded[0].contains("ALPN"));
            drop(recorded);

            assert!(
                finish_tls_handshake_observed(
                    &unknown_stream,
                    "localhost",
                    ProtocolHint::Auto,
                    Duration::from_millis(5),
                    PeerChainCapture::Skip,
                    None,
                )
                .is_err()
            );
        }
    }

    mod unified {
        use std::collections::VecDeque;
        use std::fmt;
        use std::future::{Future, poll_fn};
        use std::io;
        use std::marker::PhantomData;
        use std::net::SocketAddr;
        use std::pin::pin;
        use std::rc::Rc;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        use crate::core::time::MonoTime;

        use crate::client::HttpEngineBuilder;
        use crate::error::{AioductError, HttpProtocolError, HttpProtocolVersion};
        use crate::http2::Http2Config;
        use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
        use crate::mode::{EngineMode, LocalMode, SendMode};
        use crate::observer::{
            ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner,
            Interest, NoopRequestObservation, Observer, RequestInfo,
        };
        use crate::pool::{HttpConnection, ProtocolHint};
        use crate::runtime::fake::{FakeClock, FakeHandle, FakeLocalRuntime, FakeRuntime};
        use crate::runtime::task_group::TaskGroup;
        use crate::runtime::transport::TransportLifetime;
        use crate::runtime::{
            ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll,
            SocketConfig,
        };

        use super::super::{ConnectProtocolMode, H2PeerSettingsRequirement};
        use super::RecordingObserver;

        fn is_ready_now<F: Future>(fut: F) -> bool {
            let mut cx = Context::from_waker(Waker::noop());
            pin!(fut).poll(&mut cx).is_ready()
        }

        #[derive(Default)]
        struct PipeHalf {
            buf: VecDeque<u8>,
            write_closed: bool,
            read_closed: bool,
            read_waker: Option<Waker>,
        }

        struct MemoryDuplex {
            incoming: Arc<Mutex<PipeHalf>>,
            outgoing: Arc<Mutex<PipeHalf>>,
        }

        impl MemoryDuplex {
            fn pair() -> (Self, Self) {
                let a_to_b = Arc::new(Mutex::new(PipeHalf::default()));
                let b_to_a = Arc::new(Mutex::new(PipeHalf::default()));
                (
                    Self {
                        incoming: Arc::clone(&b_to_a),
                        outgoing: Arc::clone(&a_to_b),
                    },
                    Self {
                        incoming: a_to_b,
                        outgoing: b_to_a,
                    },
                )
            }

            fn close_read(&self) {
                let _waker = {
                    let mut incoming = self.incoming.lock().unwrap_or_else(|err| err.into_inner());
                    incoming.read_closed = true;
                    incoming.read_waker.take()
                };
            }

            fn close_write(&self) {
                let waker = {
                    let mut outgoing = self.outgoing.lock().unwrap_or_else(|err| err.into_inner());
                    outgoing.write_closed = true;
                    outgoing.read_waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }

            async fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                poll_fn(|cx| {
                    let mut incoming = self.incoming.lock().unwrap();
                    if incoming.buf.is_empty() {
                        if incoming.write_closed {
                            return Poll::Ready(Ok(0));
                        }
                        incoming.read_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    let n = buf.len().min(incoming.buf.len());
                    for slot in &mut buf[..n] {
                        *slot = incoming.buf.pop_front().unwrap();
                    }
                    Poll::Ready(Ok(n))
                })
                .await
            }

            async fn write_all_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
                while !data.is_empty() {
                    let n = poll_fn(|cx| self.poll_write(cx, data)).await?;
                    data = &data[n..];
                }
                Ok(())
            }

            fn close_peer_handle(&self) -> impl FnOnce() + Send + use<> {
                let incoming = Arc::clone(&self.incoming);
                let outgoing = Arc::clone(&self.outgoing);
                move || {
                    let waker = {
                        let mut inc = incoming.lock().unwrap();
                        inc.write_closed = true;
                        inc.read_waker.take()
                    };
                    {
                        let mut out = outgoing.lock().unwrap();
                        out.read_closed = true;
                    }
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                }
            }
        }

        impl Drop for MemoryDuplex {
            fn drop(&mut self) {
                self.close_read();
                self.close_write();
            }
        }

        impl PollRead for MemoryDuplex {
            fn poll_read(
                &mut self,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<ReadStatus>> {
                if buf.is_empty() {
                    return Poll::Ready(Err(empty_read_buf_error()));
                }
                let mut incoming = self.incoming.lock().unwrap();
                if incoming.buf.is_empty() {
                    if incoming.write_closed {
                        return Poll::Ready(Ok(ReadStatus::Eof));
                    }
                    incoming.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = buf.len().min(incoming.buf.len());
                for slot in &mut buf[..n] {
                    *slot = incoming.buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(ReadStatus::Bytes(n)))
            }
        }

        impl PollWrite for MemoryDuplex {
            fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let waker = {
                    let mut outgoing = self.outgoing.lock().unwrap();
                    if outgoing.write_closed || outgoing.read_closed {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "memory duplex peer closed",
                        )));
                    }
                    outgoing.buf.extend(buf);
                    outgoing.read_waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.close_write();
                Poll::Ready(Ok(()))
            }
        }

        impl SocketConfig for MemoryDuplex {
            fn set_keepalive(
                &self,
                _time: Duration,
                _interval: Option<Duration>,
                _retries: Option<u32>,
            ) -> io::Result<()> {
                Ok(())
            }
        }

        struct LocalStream<S> {
            inner: S,
            _not_send: PhantomData<Rc<()>>,
        }

        impl<S> LocalStream<S> {
            fn new(inner: S) -> Self {
                Self {
                    inner,
                    _not_send: PhantomData,
                }
            }
        }

        impl<S: PollRead> PollRead for LocalStream<S> {
            fn poll_read(
                &mut self,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<ReadStatus>> {
                self.inner.poll_read(cx, buf)
            }
        }

        impl<S: PollWrite> PollWrite for LocalStream<S> {
            fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                self.inner.poll_write(cx, buf)
            }

            fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.inner.poll_flush(cx)
            }

            fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.inner.poll_shutdown(cx)
            }

            fn is_write_vectored(&self) -> bool {
                self.inner.is_write_vectored()
            }

            fn poll_write_vectored(
                &mut self,
                cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.inner.poll_write_vectored(cx, bufs)
            }
        }

        #[derive(Clone, Default)]
        struct NoopConnector;

        impl NoopConnector {
            fn unsupported(lifetime: TransportLifetime) -> io::Result<MemoryDuplex> {
                lifetime.finish(Ok(()));
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "noop test connector",
                ))
            }
        }

        impl ConnectorSend for NoopConnector {
            type Stream = MemoryDuplex;

            async fn connect(
                &self,
                _addr: SocketAddr,
                lifetime: TransportLifetime,
            ) -> io::Result<Self::Stream> {
                Self::unsupported(lifetime)
            }
        }

        impl ConnectorLocal for NoopConnector {
            type Stream = MemoryDuplex;

            async fn connect(
                &self,
                _addr: SocketAddr,
                lifetime: TransportLifetime,
            ) -> io::Result<Self::Stream> {
                Self::unsupported(lifetime)
            }
        }

        use super::super::HttpEngineInner;

        type TestEngine<R, M> = HttpEngineInner<R, NoopConnector, M>;
        type RecordedEvents = Arc<Mutex<Vec<String>>>;

        fn build_engine<R, M>(interest: Interest) -> (TestEngine<R, M>, RecordedEvents)
        where
            M: EngineMode<R, NoopConnector, RecordingObserver>,
        {
            let (observer, events) = RecordingObserver::new(interest);
            let builder = HttpEngineBuilder::<R, _, _, M>::new(NoopConnector).observer(observer);
            (builder.build().unwrap().into_inner_for_test(), events)
        }

        #[test]
        fn unified_connect_protocol_driver_preserves_send_and_accepts_local_modes() {
            fn assert_send<F: Future + Send>(_fut: F) {}
            fn assert_future<F: Future>(_fut: F) {}

            #[allow(dead_code)]
            fn check_send_mode<R, C, S>(
                engine: &HttpEngineInner<R, C, SendMode>,
                streams: [S; 6],
                obs: Option<ConnectionObservationOwner>,
                group: TaskGroup,
            ) where
                R: RuntimePoll,
                C: ConnectorSend,
                S: PollRead + PollWrite + Send + Unpin + 'static,
            {
                let [s1, s2, s3, s4, s5, s6] = streams;
                assert_send(engine.connect_h1_with_observation(s1, obs.clone(), group.clone()));
                assert_send(engine.handshake_h2(
                    s2,
                    obs.clone(),
                    H2PeerSettingsRequirement::NotRequired,
                    group.clone(),
                ));
                assert_send(engine.connect_h2_prior_knowledge_with_observation(
                    s3,
                    obs.clone(),
                    group.clone(),
                ));
                assert_send(
                    engine.connect_h2_prior_knowledge_confirmed_with_observation(
                        s4,
                        obs.clone(),
                        group.clone(),
                    ),
                );
                assert_send(engine.connect_plaintext_with_hint_observed(
                    s5,
                    false,
                    obs.clone(),
                    group.clone(),
                ));
                assert_send(engine.connect_tls_with_hint_observed_with_owner(
                    s6,
                    "example.test",
                    ProtocolHint::Auto,
                    obs,
                    group,
                    None,
                ));
            }

            #[allow(dead_code)]
            fn check_local_mode<R, C, S>(
                engine: &HttpEngineInner<R, C, LocalMode>,
                streams: [LocalStream<S>; 6],
                obs: Option<ConnectionObservationOwner>,
                group: TaskGroup,
            ) where
                R: RuntimeLocal,
                C: ConnectorLocal + Clone,
                S: PollRead + PollWrite + Unpin + 'static,
            {
                let [s1, s2, s3, s4, s5, s6] = streams;
                assert_future(engine.connect_h1_with_observation(s1, obs.clone(), group.clone()));
                assert_future(engine.handshake_h2(
                    s2,
                    obs.clone(),
                    H2PeerSettingsRequirement::NotRequired,
                    group.clone(),
                ));
                assert_future(engine.connect_h2_prior_knowledge_with_observation(
                    s3,
                    obs.clone(),
                    group.clone(),
                ));
                assert_future(
                    engine.connect_h2_prior_knowledge_confirmed_with_observation(
                        s4,
                        obs.clone(),
                        group.clone(),
                    ),
                );
                assert_future(engine.connect_plaintext_with_hint_observed(
                    s5,
                    true,
                    obs.clone(),
                    group.clone(),
                ));
                assert_future(engine.connect_tls_with_hint_observed_with_owner(
                    s6,
                    "example.test",
                    ProtocolHint::Auto,
                    obs,
                    group,
                    None,
                ));
            }

            #[cfg(feature = "rustls")]
            #[allow(dead_code)]
            fn check_tls_connect_stream<S: PollRead + PollWrite + Send + Unpin>(
                connector: &crate::tls::RustlsConnector,
                send_stream: S,
                local_stream: LocalStream<S>,
            ) {
                assert_send(connector.connect_stream("example.test", send_stream));
                assert_future(connector.connect_stream("example.test", local_stream));
            }
        }

        #[test]
        fn connect_h1_with_observation_tracks_lifecycle_handoff_and_teardown_in_both_modes() {
            fn run<R, M, S>(
                rt: &FakeHandle,
                wrap: impl Fn(MemoryDuplex) -> S,
                expect_local_handoff: bool,
            ) where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let (engine, events) = build_engine::<R, M>(
                    Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                );

                // 1. Cancelling a live H1 driver via `group.close()` drops the erased
                //    stream before `transport.driver_ended`, emitting `Detached`.
                let (client_io, _server_io) = MemoryDuplex::pair();
                let obs = engine.begin_connection_observation();
                let group = TaskGroup::default();

                let pooled = rt
                    .block_on(engine.connect_h1_with_observation(
                        wrap(client_io),
                        obs,
                        group.clone(),
                    ))
                    .expect("H1 handshake must succeed");
                assert!(matches!(pooled.conn, HttpConnection::H1(_)));
                assert_eq!(pooled.local_h1_handoff.is_some(), expect_local_handoff);
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1, "unexpected events: {recorded:?}");
                    assert!(
                        recorded[0].starts_with("established:")
                            && recorded[0].ends_with(":HTTP/1.1"),
                        "expected H1 Established event, got {recorded:?}"
                    );
                }

                group.close();
                rt.block_on(group.drained());
                drop(pooled);
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(
                        recorded.len(),
                        2,
                        "expected cancel teardown event, got {recorded:?}"
                    );
                    assert_eq!(recorded[1], "detached");
                }

                // 2. Dropping the sender while the peer is still open lets Hyper shut down
                //    cleanly (`Ok`), invoking `transport.driver_ended(None)` -> `Closed(None)`.
                events.lock().unwrap().clear();
                let (client_io, _server_io) = MemoryDuplex::pair();
                let obs = engine.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.connect_h1_with_observation(
                        wrap(client_io),
                        obs,
                        group.clone(),
                    ))
                    .expect("H1 handshake must succeed");
                drop(pooled);
                rt.run_until_stalled();
                group.close();
                rt.block_on(group.drained());
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 2, "expected clean close, got {recorded:?}");
                    assert!(
                        recorded[0].starts_with("established:")
                            && recorded[0].ends_with(":HTTP/1.1"),
                        "unexpected events: {recorded:?}"
                    );
                    assert_eq!(recorded[1], "closed:ok");
                }

                // 3. Peer EOF while idle ends the H1 driver with an error, invoking
                //    `transport.driver_ended(Some(err))` -> `Closed(Some(err))`.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                let obs = engine.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.connect_h1_with_observation(
                        wrap(client_io),
                        obs,
                        group.clone(),
                    ))
                    .expect("H1 handshake must succeed");
                drop(server_io);
                rt.run_until_stalled();
                drop(pooled);
                group.close();
                rt.block_on(group.drained());
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(
                        recorded.len(),
                        2,
                        "expected error-driven close, got {recorded:?}"
                    );
                    assert!(
                        recorded[0].starts_with("established:")
                            && recorded[0].ends_with(":HTTP/1.1"),
                        "unexpected events: {recorded:?}"
                    );
                    assert!(
                        recorded[1].starts_with("closed:err:"),
                        "expected Closed(Some(err)), got {recorded:?}"
                    );
                }

                // 4. `observation == None` exercises the unwrapped `connect_h1_erased` branch
                //    and `connect_plaintext_with_hint_observed(..., force_h2c)` routing.
                events.lock().unwrap().clear();
                let (client_io, _server_io) = MemoryDuplex::pair();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.connect_plaintext_with_hint_observed(
                        wrap(client_io),
                        false,
                        None,
                        group.clone(),
                    ))
                    .expect("unobserved plaintext H1 handshake must succeed");
                assert!(matches!(pooled.conn, HttpConnection::H1(_)));
                assert_eq!(pooled.local_h1_handoff.is_some(), expect_local_handoff);
                assert!(events.lock().unwrap().is_empty());
                group.close();
                rt.block_on(group.drained());
                drop(pooled);

                let (client_io, _server_io) = MemoryDuplex::pair();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.connect_plaintext_with_hint_observed(
                        wrap(client_io),
                        true,
                        None,
                        group.clone(),
                    ))
                    .expect("unobserved plaintext H2 handshake must succeed");
                assert!(matches!(pooled.conn, HttpConnection::H2(_)));
                assert!(events.lock().unwrap().is_empty());
                group.close();
                rt.block_on(group.drained());
                drop(pooled);
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, MemoryDuplex>(rt, |s| s, false);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(
                    rt,
                    LocalStream::new,
                    true,
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[test]
        fn probe_preserves_rejections_arriving_while_arming_the_timer() {
            // Let the socket task process the peer's bytes while the caller
            // is registering its timeout, not before or after that poll.
            struct Interleaved;
            impl RuntimeCompletion for Interleaved {
                type Mode = SendMode;
                type Sleep = <FakeRuntime as RuntimeCompletion>::Sleep;

                fn now() -> MonoTime {
                    FakeRuntime::now()
                }

                fn system_time() -> std::time::SystemTime {
                    FakeRuntime::system_time()
                }

                fn sleep(duration: Duration) -> Self::Sleep {
                    FakeRuntime::sleep(duration)
                }

                fn sleep_until(deadline: MonoTime) -> Self::Sleep {
                    FakeRuntime::block_on(FakeRuntime::sleep(Duration::from_nanos(1))).unwrap();
                    FakeRuntime::sleep_until(deadline)
                }

                fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
                    FakeRuntime::block_on(future)
                }
            }
            impl RuntimePoll for Interleaved {
                fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
                    FakeRuntime::spawn_send(future);
                }
            }

            FakeRuntime::enter(|rt| {
                for (wire, code) in [
                    (b"HTTP/1.1 400 Bad Request\r\n\r\n".as_slice(), 1),
                    (&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 128, 0, 0, 0], 3),
                    (&[0, 0, 6, 4, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], 6),
                ] {
                    let (engine, events) =
                        build_engine::<Interleaved, SendMode>(Interest::CONNECTION_ESTABLISHMENT);
                    let (client, mut peer) = MemoryDuplex::pair();
                    rt.block_on(peer.write_all_bytes(wire)).unwrap();
                    let err = rt
                        .block_on(
                            engine.connect_h2_prior_knowledge_confirmed_with_observation(
                                client,
                                engine.begin_connection_observation(),
                                TaskGroup::default(),
                            ),
                        )
                        .err()
                        .expect("invalid server preface");
                    assert!(
                        matches!(err.http_protocol(), Some(HttpProtocolError::Http2Protocol {
                            reason_code, ..
                        }) if *reason_code == code),
                        "{err:?}"
                    );
                    assert_eq!(*events.lock().unwrap(), [format!("failed:{err}")]);
                }
            });
        }

        #[test]
        fn connect_h2_prior_knowledge_handles_confirmed_settings_and_early_eof_in_both_modes() {
            // Empty HTTP/2 SETTINGS frame (length=0, type=0x04, flags=0, stream=0).
            const SERVER_SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
            const SETTINGS_DELAY: Duration = Duration::from_millis(15);
            const CONFIRMATION_TIMEOUT: Duration = Duration::from_millis(200);

            async fn run_delayed_settings_peer<R: RuntimeCompletion>(mut server_io: MemoryDuplex) {
                R::sleep(SETTINGS_DELAY).await;
                if server_io
                    .write_all_bytes(SERVER_SETTINGS_FRAME)
                    .await
                    .is_err()
                {
                    return;
                }
                let mut buf = [0u8; 1024];
                while server_io.read_chunk(&mut buf).await.unwrap_or(0) > 0 {}
            }

            async fn close_after_preface(mut io: MemoryDuplex) {
                let mut buf = [0; 64];
                assert!(io.read_chunk(&mut buf).await.unwrap() > 0);
                // Half-close only. Dropping the read side as well can fail
                // the client's pending writes with BrokenPipe before EOF.
                io.close_write();
                while io.read_chunk(&mut buf).await.unwrap() > 0 {}
            }

            fn run<R, M, S>(
                rt: &FakeHandle,
                wrap: impl Fn(MemoryDuplex) -> S,
                spawn_delayed_settings: impl Fn(MemoryDuplex),
                spawn_silent_peer: impl Fn(MemoryDuplex),
                spawn_preface_then_close_peer: impl Fn(MemoryDuplex),
            ) where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let (observer, events) = RecordingObserver::new(
                    Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                );
                let engine = HttpEngineBuilder::<R, _, _, M>::new(NoopConnector)
                    .observer(observer)
                    .http2(Http2Config::new().max_concurrent_reset_streams(7))
                    .build()
                    .unwrap();

                // 1. Confirmed H2 prior-knowledge stays pending until server SETTINGS arrives,
                //    emitting zero events before acceptance, `Established(HTTP/2.0)` after,
                //    and `Closed` when `drive_h2_connection` exits naturally on sender drop.
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_delayed_settings(server_io);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = {
                    let mut fut = pin!(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                obs,
                                group.clone(),
                            )
                    );
                    assert!(
                        rt.poll_until_stalled(fut.as_mut()).is_pending(),
                        "confirmed H2 must wait for peer SETTINGS before completing"
                    );
                    assert!(
                        events.lock().unwrap().is_empty(),
                        "Established must not emit before peer SETTINGS arrives"
                    );
                    rt.advance(SETTINGS_DELAY);
                    let Poll::Ready(result) = rt.poll_until_stalled(fut.as_mut()) else {
                        panic!("confirmed H2 should complete once peer SETTINGS arrives");
                    };
                    result.expect("confirmed H2 handshake should accept server SETTINGS")
                };
                assert!(matches!(pooled.conn, HttpConnection::H2(_)));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1);
                    assert!(
                        recorded[0].starts_with("established:")
                            && recorded[0].ends_with(":HTTP/2.0"),
                        "unexpected events: {recorded:?}"
                    );
                }
                drop(pooled);
                rt.run_until_stalled();
                group.close();
                rt.block_on(group.drained());
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(
                        recorded.len(),
                        2,
                        "expected H2 lifecycle close event, got {recorded:?}"
                    );
                    assert_eq!(recorded[1], "closed:ok");
                }

                // 2. Unconfirmed H2 prior-knowledge establishes immediately without server SETTINGS.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_silent_peer(server_io);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                        wrap(client_io),
                        obs,
                        group.clone(),
                    ))
                    .expect("unconfirmed H2 handshake should succeed");
                assert!(matches!(pooled.conn, HttpConnection::H2(_)));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1, "unexpected events: {recorded:?}");
                    assert!(
                        recorded[0].starts_with("established:")
                            && recorded[0].ends_with(":HTTP/2.0"),
                        "expected H2 Established event, got {recorded:?}"
                    );
                }
                group.close();
                rt.block_on(group.drained());
                drop(pooled);

                // 3a. Immediate peer drop fails the first preface write directly,
                //     closes/drains `group`, and emits EstablishmentFailed.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                drop(server_io);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let err = rt
                    .block_on(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                obs,
                                group.clone(),
                            ),
                    )
                    .err()
                    .expect("immediate peer drop must fail H2 handshake");
                assert!(
                    matches!(
                        err.http_protocol(),
                        Some(HttpProtocolError::Io {
                            kind: io::ErrorKind::BrokenPipe,
                            ..
                        })
                    ),
                    "{err:?}"
                );
                assert!(group.is_closing(), "failed handshake must close TaskGroup");
                assert!(
                    is_ready_now(group.drained()),
                    "failed handshake must already have drained TaskGroup"
                );
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1);
                    assert!(
                        recorded[0].starts_with("failed:"),
                        "expected EstablishmentFailed, got {recorded:?}"
                    );
                }

                // 3b. Peer that accepts the client preface and closes before sending SETTINGS
                //     fails during `confirmation.accept_with_driver`, closes/drains `group`,
                //     and emits EstablishmentFailed.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_preface_then_close_peer(server_io);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let err = rt
                    .block_on(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                obs,
                                group.clone(),
                            ),
                    )
                    .err()
                    .expect("EOF after client preface must fail SETTINGS confirmation");
                assert!(
                    matches!(err, AioductError::HttpProtocol(_)),
                    "unexpected post-preface early-EOF H2 error: {err:?}"
                );
                assert!(
                    group.is_closing(),
                    "failed confirmation must close TaskGroup"
                );
                assert!(
                    is_ready_now(group.drained()),
                    "failed confirmation must already have drained TaskGroup"
                );
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1);
                    assert!(
                        recorded[0].starts_with("failed:"),
                        "expected EstablishmentFailed, got {recorded:?}"
                    );
                }

                // Drive the socket task while withholding polls of the caller.
                // Keep the peer alive until confirmation has consumed the result.
                let paused_probe = |respond: &dyn Fn(&mut MemoryDuplex)| {
                    events.lock().unwrap().clear();
                    let (client_io, mut server_io) = MemoryDuplex::pair();
                    let group = TaskGroup::default();
                    let mut probe = pin!(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                engine.inner.begin_connection_observation(),
                                group.clone(),
                            )
                    );
                    assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                    respond(&mut server_io);
                    rt.run_until_stalled();
                    (group, rt.block_on(probe))
                };

                // A failed SETTINGS acknowledgment must retain its I/O cause.
                let (group, result) = paused_probe(&|peer| {
                    peer.close_read();
                    rt.block_on(peer.write_all_bytes(SERVER_SETTINGS_FRAME))
                        .unwrap();
                });
                let err = result.err().expect("failed ACK cannot confirm a probe");
                assert_eq!(
                    err.http_protocol().and_then(HttpProtocolError::io_kind),
                    Some(io::ErrorKind::BrokenPipe),
                    "{err:?}"
                );
                assert_eq!(*events.lock().unwrap(), [format!("failed:{err}")]);
                assert!(is_ready_now(group.drained()));

                // Keep the socket task running while the caller is not polled. Only
                // the time the final SETTINGS byte arrives should decide the probe.
                for delay_ms in [199, 200, 260] {
                    let (group, result) = paused_probe(&|peer| {
                        rt.block_on(peer.write_all_bytes(&SERVER_SETTINGS_FRAME[..8]))
                            .unwrap();
                        rt.run_until_stalled();
                        rt.advance(Duration::from_millis(delay_ms));
                        rt.block_on(peer.write_all_bytes(&SERVER_SETTINGS_FRAME[8..]))
                            .unwrap();
                        rt.run_until_stalled();
                        rt.advance(Duration::from_millis(100));
                    });
                    if delay_ms < 200 {
                        drop(result.expect("timely SETTINGS survives delayed polling"));
                    } else {
                        let err = result.err().expect("late SETTINGS must not win the race");
                        assert!(err.is_timeout(), "{err:?}");
                    }
                    group.close();
                    rt.block_on(group.drained());
                }

                // A late rejection or FIN cannot displace an already elapsed
                // probe deadline just because the caller was not scheduled.
                for late in [b"HTTP/1.1 400 Bad Request\r\n\r\n".as_slice(), b""] {
                    let (group, result) = paused_probe(&|peer| {
                        rt.advance(CONFIRMATION_TIMEOUT);
                        rt.block_on(peer.write_all_bytes(late)).unwrap();
                        peer.close_write();
                    });
                    let err = result.err().expect("probe must time out");
                    assert!(err.is_timeout(), "late {late:?}: {err:?}");
                    assert!(is_ready_now(group.drained()));
                }

                // 4. Silent open peer triggers `CONFIRMATION_TIMEOUT` on the runtime virtual clock.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_silent_peer(server_io);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let err = {
                    let mut fut = pin!(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                obs,
                                group.clone(),
                            )
                    );
                    assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                    assert_eq!(rt.pending_timers(), 1);
                    rt.advance(CONFIRMATION_TIMEOUT);
                    let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                        panic!("silent peer must fail confirmed H2 after CONFIRMATION_TIMEOUT");
                    };
                    err
                };
                assert!(err.is_timeout(), "expected SETTINGS timeout, got {err:?}");
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Timeout {
                        version: Some(HttpProtocolVersion::Http2),
                        ..
                    })
                ));
                assert!(group.is_closing());
                assert!(is_ready_now(group.drained()));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 1);
                    assert!(
                        recorded[0].starts_with("failed:") && recorded[0].contains("SETTINGS"),
                        "unexpected events: {recorded:?}"
                    );
                }

                // 5. Dropping a pending confirmed H2 handshake closes `group`, releases
                //    `H2Driver`, cancels the confirmation timer, and lets an outer
                //    `EstablishmentScope` emit `EstablishmentCancelled`.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_silent_peer(server_io);
                let obs = engine.inner.begin_connection_observation().unwrap();
                let scope = obs.establishment_scope().unwrap();
                let group = TaskGroup::default();
                {
                    let mut fut = pin!(
                        engine
                            .inner
                            .connect_h2_prior_knowledge_confirmed_with_observation(
                                wrap(client_io),
                                Some(obs),
                                group.clone(),
                            )
                    );
                    assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                    assert_eq!(rt.pending_timers(), 1);
                }
                drop(scope);
                rt.run_until_stalled();
                assert!(
                    group.is_closing(),
                    "cancelled handshake must close TaskGroup"
                );
                assert!(is_ready_now(group.drained()));
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(*events.lock().unwrap(), vec!["cancelled"]);
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, MemoryDuplex>(
                    rt,
                    |s| s,
                    |io| FakeRuntime::spawn_send(run_delayed_settings_peer::<FakeRuntime>(io)),
                    |mut io| {
                        FakeRuntime::spawn_send(async move {
                            let mut buf = [0u8; 1024];
                            while io.read_chunk(&mut buf).await.unwrap_or(0) > 0 {}
                        });
                    },
                    |io| FakeRuntime::spawn_send(close_after_preface(io)),
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(
                    rt,
                    LocalStream::new,
                    |io| {
                        FakeLocalRuntime::spawn_local(
                            run_delayed_settings_peer::<FakeLocalRuntime>(io),
                        );
                    },
                    |mut io| {
                        FakeLocalRuntime::spawn_local(async move {
                            let mut buf = [0u8; 1024];
                            while io.read_chunk(&mut buf).await.unwrap_or(0) > 0 {}
                        });
                    },
                    |io| FakeLocalRuntime::spawn_local(close_after_preface(io)),
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[cfg(not(feature = "rustls"))]
        #[test]
        fn connect_tls_reports_missing_rustls_feature_in_both_modes() {
            async fn run<R, M, S>(wrap: impl FnOnce(MemoryDuplex) -> S)
            where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let (engine, events) = build_engine::<R, M>(Interest::CONNECTION_ESTABLISHMENT);
                let (client_io, _server_io) = MemoryDuplex::pair();
                let obs = engine.begin_connection_observation();
                let err = engine
                    .connect_tls_with_hint_observed_with_owner(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        TaskGroup::default(),
                        None,
                    )
                    .await
                    .err()
                    .expect("missing rustls feature must fail TLS connect");
                assert!(matches!(err, AioductError::Tls(_)));
                assert!(err.to_string().contains("rustls"));
                let recorded = events.lock().unwrap();
                assert_eq!(recorded.len(), 1);
                assert!(recorded[0].starts_with("failed:") && recorded[0].contains("rustls"));
            }

            FakeRuntime::enter(|rt| {
                rt.block_on(run::<FakeRuntime, SendMode, MemoryDuplex>(|s| s));
            });
            FakeLocalRuntime::enter(|rt| {
                rt.block_on(
                    run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(LocalStream::new),
                );
            });
        }

        #[cfg(feature = "rustls")]
        #[test]
        fn connect_tls_uses_runtime_clock_dispatches_alpn_and_respects_mode_peer_chain_policy() {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
            use rustls::pki_types::{CertificateDer, PrivateKeyDer};
            use rustls::{ServerConfig, ServerConnection};

            use crate::tls::{Certificate, RustlsConnector, crypto_provider};

            fn build_ca_and_leaf() -> (Certificate, CertificateDer<'static>, PrivateKeyDer<'static>)
            {
                let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
                ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                let ca_key = KeyPair::generate().unwrap();
                let ca_cert = ca_params.self_signed(&ca_key).unwrap();
                let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

                let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
                leaf_params.is_ca = IsCa::NoCa;
                let leaf_key = KeyPair::generate().unwrap();
                let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

                (
                    Certificate::from_der(ca_cert.der().to_vec()),
                    CertificateDer::from(leaf_cert.der().to_vec()),
                    PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
                )
            }

            async fn drive_tls_server<R: RuntimeCompletion>(
                mut server_io: MemoryDuplex,
                server_cfg: Arc<ServerConfig>,
                handshake_delay: Duration,
            ) {
                let mut server = ServerConnection::new(server_cfg).unwrap();
                let mut read_buf = [0u8; 4096];
                let mut write_buf = Vec::new();
                let mut slept = false;

                loop {
                    while server.wants_write() {
                        write_buf.clear();
                        let _ = server.write_tls(&mut write_buf);
                        if write_buf.is_empty()
                            || server_io.write_all_bytes(&write_buf).await.is_err()
                        {
                            return;
                        }
                    }

                    let Ok(n) = server_io.read_chunk(&mut read_buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let mut slice = &read_buf[..n];
                    let mut plaintext_drain = [0u8; 1024];
                    while !slice.is_empty() {
                        match server.read_tls(&mut slice) {
                            Ok(0) => return,
                            Ok(_) => {}
                            Err(_) => return,
                        }
                        if server.process_new_packets().is_err() {
                            while server.wants_write() {
                                write_buf.clear();
                                let _ = server.write_tls(&mut write_buf);
                                if write_buf.is_empty()
                                    || server_io.write_all_bytes(&write_buf).await.is_err()
                                {
                                    break;
                                }
                            }
                            return;
                        }
                        // Drain any decrypted application data so rustls's deframer buffer
                        // cannot stall `read_tls`.
                        while matches!(
                            std::io::Read::read(&mut server.reader(), &mut plaintext_drain),
                            Ok(read) if read > 0
                        ) {}
                    }
                    // Sleep on the runtime's virtual clock after ClientHello arrives
                    // so `R::now()` measures an exact deterministic TLS duration.
                    if !slept {
                        slept = true;
                        R::sleep(handshake_delay).await;
                    }
                }
            }

            #[derive(Clone)]
            struct TlsFixture {
                ca_cert: Certificate,
                leaf_cert: CertificateDer<'static>,
                leaf_key_der: Vec<u8>,
            }

            impl TlsFixture {
                fn server_config(&self, alpn: &[&[u8]]) -> Arc<ServerConfig> {
                    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![self.leaf_cert.clone()],
                            PrivateKeyDer::Pkcs8(self.leaf_key_der.clone().into()),
                        )
                        .unwrap();
                    cfg.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
                    Arc::new(cfg)
                }
            }

            let (ca_cert, leaf_cert, leaf_key) = build_ca_and_leaf();
            let fixture = TlsFixture {
                ca_cert,
                leaf_cert,
                leaf_key_der: leaf_key.secret_der().to_vec(),
            };

            fn run<R, M, S>(
                rt: &FakeHandle,
                fixture: TlsFixture,
                wrap: impl Fn(MemoryDuplex) -> S,
                spawn_tls_peer: impl Fn(MemoryDuplex, Arc<ServerConfig>, Duration),
                spawn_raw_peer: impl Fn(MemoryDuplex, &'static [u8]),
                expect_local_handoff_for_h1: bool,
            ) where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let connector =
                    RustlsConnector::with_extra_roots(std::slice::from_ref(&fixture.ca_cert));
                assert!(connector.can_verify_coalesced());
                let (observer, events) = RecordingObserver::new(
                    Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                );
                let mut engine = HttpEngineBuilder::<R, _, _, M>::new(NoopConnector)
                    .observer(observer)
                    .tls(connector)
                    .build()
                    .unwrap();
                assert!(
                    engine.inner.core.connection_coalescing,
                    "both SendMode and LocalMode default connection_coalescing to true"
                );

                // 1a. Negotiated H2 with coalescing enabled: virtual clock duration, ALPN
                //     dispatch, and peer_chain capture in both SendMode and LocalMode.
                let h2_delay = Duration::from_millis(37);
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(server_io, fixture.server_config(&[b"h2"]), h2_delay);

                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let mut callback_dur = None;
                let mut callback_alpn = None;
                let pooled = rt
                    .block_on(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        group.clone(),
                        |stream, dur| {
                            events
                                .lock()
                                .unwrap()
                                .push("callback:TlsHandshake".to_owned());
                            callback_alpn = stream
                                .tls_connection()
                                .alpn_protocol()
                                .map(ToOwned::to_owned);
                            callback_dur = Some(dur);
                        },
                    ))
                    .expect("TLS+H2 handshake should succeed");
                assert!(matches!(pooled.conn, HttpConnection::H2(_)));
                assert_eq!(callback_alpn.as_deref(), Some(b"h2".as_slice()));
                assert_eq!(callback_dur, Some(h2_delay));
                assert_eq!(pooled.tls_handshake_duration, Some(h2_delay));
                assert!(pooled.tls_info.is_some());
                assert!(pooled.peer_chain.is_some());
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 4, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert_eq!(recorded[1], "completed:TlsHandshake");
                    assert_eq!(recorded[2], "callback:TlsHandshake");
                    assert!(
                        recorded[3].starts_with("established:")
                            && recorded[3].ends_with(":HTTP/2.0"),
                        "unexpected established event: {recorded:?}"
                    );
                }
                group.close();
                rt.block_on(group.drained());
                drop(pooled);

                // 1b. Negotiated H2 with coalescing disabled skips peer_chain capture in both modes.
                events.lock().unwrap().clear();
                engine.inner_mut().core.connection_coalescing = false;
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(server_io, fixture.server_config(&[b"h2"]), Duration::ZERO);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.inner.connect_tls_with_hint_observed_with_owner(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        group.clone(),
                        None,
                    ))
                    .expect("TLS+H2 handshake with coalescing disabled should succeed");
                assert!(matches!(pooled.conn, HttpConnection::H2(_)));
                assert!(pooled.tls_info.is_some());
                assert!(
                    pooled.peer_chain.is_none(),
                    "disabling connection_coalescing must skip peer_chain capture"
                );
                group.close();
                rt.block_on(group.drained());
                drop(pooled);
                engine.inner_mut().core.connection_coalescing = true;

                // 2. Negotiated HTTP/1.1 with `Interest::CONNECTION_LIFECYCLE`: exercises
                //    inline `DynIo` observation on `TlsStream`, virtual clock duration, H1 handoff, and teardown.
                events.lock().unwrap().clear();
                let h1_delay = Duration::from_millis(19);
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(server_io, fixture.server_config(&[b"http/1.1"]), h1_delay);

                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let mut callback_dur = None;
                let mut callback_alpn = None;
                let pooled = rt
                    .block_on(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        group.clone(),
                        |stream, dur| {
                            events
                                .lock()
                                .unwrap()
                                .push("callback:TlsHandshake".to_owned());
                            callback_alpn = stream
                                .tls_connection()
                                .alpn_protocol()
                                .map(ToOwned::to_owned);
                            callback_dur = Some(dur);
                        },
                    ))
                    .expect("TLS+H1 handshake should succeed");
                assert!(matches!(pooled.conn, HttpConnection::H1(_)));
                assert_eq!(callback_alpn.as_deref(), Some(b"http/1.1".as_slice()));
                assert_eq!(callback_dur, Some(h1_delay));
                assert_eq!(pooled.tls_handshake_duration, Some(h1_delay));
                assert!(pooled.tls_info.is_some());
                assert!(pooled.peer_chain.is_none());
                assert_eq!(
                    pooled.local_h1_handoff.is_some(),
                    expect_local_handoff_for_h1
                );
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 4, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert_eq!(recorded[1], "completed:TlsHandshake");
                    assert_eq!(recorded[2], "callback:TlsHandshake");
                    assert!(
                        recorded[3].starts_with("established:")
                            && recorded[3].ends_with(":HTTP/1.1"),
                        "unexpected established event: {recorded:?}"
                    );
                }
                drop(pooled);
                rt.run_until_stalled();
                group.close();
                rt.block_on(group.drained());
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(
                        recorded.len(),
                        5,
                        "expected TLS+H1 transport close event, got {recorded:?}"
                    );
                    assert_eq!(recorded[4], "closed:ok");
                }

                // 3. Plaintext garbage fails TLS handshake with InvalidData (peer stays open
                //    so BrokenPipe cannot mask the TLS error) and emits EstablishmentFailed only.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_raw_peer(server_io, b"not a tls record");
                let obs = engine.inner.begin_connection_observation();
                let mut callback_called = false;
                let err = rt
                    .block_on(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        TaskGroup::default(),
                        |_, _| callback_called = true,
                    ))
                    .err()
                    .expect("garbage bytes must fail TLS handshake");
                assert!(!callback_called);
                assert!(
                    matches!(
                        err,
                        AioductError::Tls(crate::tls::TlsError::Handshake { .. })
                    ),
                    "expected TLS Handshake error, got {err:?}"
                );
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 2, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert!(recorded[1].starts_with("failed:"));
                }

                // 4. Required H2 ALPN rejected against a no-ALPN server fails with Unsupported
                //    and suppresses BOTH `on_tls_complete` and `PhaseCompleted(TlsHandshake)`.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(server_io, fixture.server_config(&[]), Duration::ZERO);
                let obs = engine.inner.begin_connection_observation();
                let mut callback_called = false;
                let err = rt
                    .block_on(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Http2,
                        obs,
                        TaskGroup::default(),
                        |_, _| callback_called = true,
                    ))
                    .err()
                    .expect("required H2 must reject no-ALPN server");
                assert!(
                    !callback_called,
                    "on_tls_complete must not fire when ALPN validation rejects the handshake"
                );
                assert!(
                    matches!(err, AioductError::Unsupported(ref msg) if msg.contains("HTTP/2")),
                    "expected Unsupported HTTP/2 ALPN error, got {err:?}"
                );
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 2, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert!(recorded[1].starts_with("failed:") && recorded[1].contains("HTTP/2"));
                }

                // 5. Dropping a pending TLS handshake while the peer sleeps cancels cleanly,
                //    drops the client stream, skips `on_tls_complete`, and lets an outer
                //    `EstablishmentScope` emit `EstablishmentCancelled`.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(
                    server_io,
                    fixture.server_config(&[b"http/1.1"]),
                    Duration::from_millis(50),
                );
                let obs = engine.inner.begin_connection_observation().unwrap();
                let scope = obs.establishment_scope().unwrap();
                let mut callback_called = false;
                {
                    let mut fut = pin!(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        Some(obs),
                        TaskGroup::default(),
                        |_, _| callback_called = true,
                    ));
                    assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                    assert_eq!(rt.pending_timers(), 1);
                }
                drop(scope);
                assert!(!callback_called);
                // Advance past the server's sleep so the peer task observes BrokenPipe on
                // its ServerHello write and exits cleanly.
                rt.advance(Duration::from_millis(50));
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
                assert_eq!(
                    *events.lock().unwrap(),
                    vec!["started:TlsHandshake", "cancelled"]
                );

                // 6. Peer closes inside `on_tls_complete`: `TlsStream::poll_write` buffers the
                //    24-byte H2 client preface and defers the underlying BrokenPipe error, so
                //    `connect_tls_erased` completes (`Established(HTTP/2.0)`) and spawns the
                //    H2 driver; once polled, the driver surfaces the deferred transport error,
                //    exits `group`, and emits `Closed(Some(err))` even while `pooled` is alive.
                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                let close_peer = client_io.close_peer_handle();
                spawn_tls_peer(server_io, fixture.server_config(&[b"h2"]), Duration::ZERO);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.inner.connect_tls_with_callback_for_test(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        group.clone(),
                        |_, _| {
                            events
                                .lock()
                                .unwrap()
                                .push("callback:TlsHandshake".to_owned());
                            close_peer();
                        },
                    ))
                    .expect("TlsStream defers single-write BrokenPipe on H2 client preface");
                let HttpConnection::H2(sender) = &pooled.conn else {
                    panic!("expected H2 connection");
                };
                rt.run_until_stalled();
                assert!(
                    sender.is_closed(),
                    "spawned H2 driver must exit on deferred BrokenPipe"
                );
                group.close();
                assert!(is_ready_now(group.drained()));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 5, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert_eq!(recorded[1], "completed:TlsHandshake");
                    assert_eq!(recorded[2], "callback:TlsHandshake");
                    assert!(
                        recorded[3].starts_with("established:")
                            && recorded[3].ends_with(":HTTP/2.0"),
                        "unexpected established event: {recorded:?}"
                    );
                    assert!(
                        recorded[4].starts_with("closed:err:"),
                        "expected H2 driver close error on deferred BrokenPipe, got {recorded:?}"
                    );
                }
                drop(pooled);

                // 7. Production `connect_tls_with_hint_observed_with_owner` completes
                //    `AcquisitionPhases` after TLS handshake and before protocol establishment.
                struct AcquisitionRecorder {
                    events: Arc<Mutex<Vec<String>>>,
                }

                impl Observer for AcquisitionRecorder {
                    type Context = ();
                    type Observation = Self;
                    type ConnectionObservation = crate::observer::NoopConnectionObservation;

                    fn begin(
                        &self,
                        _: RequestInfo<'_>,
                        _: Option<()>,
                    ) -> (Interest, Self::Observation) {
                        (
                            Interest::CONNECTION_ACQUISITION,
                            Self {
                                events: Arc::clone(&self.events),
                            },
                        )
                    }

                    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                        (Interest::EMPTY, crate::observer::NoopConnectionObservation)
                    }
                }

                impl crate::observer::RequestObservation for AcquisitionRecorder {
                    fn on_connection_acquisition(
                        &self,
                        event: &crate::observer::ConnectionAcquisitionEvent<'_>,
                    ) {
                        match event {
                            crate::observer::ConnectionAcquisitionEvent::PhaseStarted {
                                phase,
                                ..
                            } => self
                                .events
                                .lock()
                                .unwrap()
                                .push(format!("acq:started:{phase:?}")),
                            crate::observer::ConnectionAcquisitionEvent::PhaseCompleted {
                                phase,
                                ..
                            } => self
                                .events
                                .lock()
                                .unwrap()
                                .push(format!("acq:completed:{phase:?}")),
                            _ => {}
                        }
                    }
                }

                events.lock().unwrap().clear();
                let (client_io, server_io) = MemoryDuplex::pair();
                spawn_tls_peer(
                    server_io,
                    fixture.server_config(&[b"http/1.1"]),
                    Duration::ZERO,
                );
                let acq_recorder = AcquisitionRecorder {
                    events: Arc::clone(&events),
                };
                let req_handle = crate::observer::RequestObservationHandle::new(
                    &acq_recorder,
                    RequestInfo {
                        method: &http::Method::GET,
                        initial_uri: &http::Uri::from_static("https://localhost/"),
                    },
                    None,
                )
                .unwrap();
                let attempt_obs = req_handle.attempt_observer().unwrap();
                let mut phases = crate::observer::AcquisitionPhases::new(Some(&attempt_obs));
                phases.start(crate::observer::ConnectionAcquisitionPhase::TlsHandshake);
                let obs = engine.inner.begin_connection_observation();
                let group = TaskGroup::default();
                let pooled = rt
                    .block_on(engine.inner.connect_tls_with_hint_observed_with_owner(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        group.clone(),
                        Some(&mut phases),
                    ))
                    .expect("production TLS+H1 path should complete acquisition phase");
                assert!(matches!(pooled.conn, HttpConnection::H1(_)));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 5, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "acq:started:TlsHandshake");
                    assert_eq!(recorded[1], "started:TlsHandshake");
                    assert_eq!(recorded[2], "completed:TlsHandshake");
                    assert_eq!(recorded[3], "acq:completed:TlsHandshake");
                    assert!(
                        recorded[4].starts_with("established:")
                            && recorded[4].ends_with(":HTTP/1.1"),
                        "unexpected established event: {recorded:?}"
                    );
                }
                drop(pooled);
                rt.run_until_stalled();
                group.close();
                rt.block_on(group.drained());

                // 8. Missing TLS connector emits `[started:TlsHandshake, failed:...]`.
                events.lock().unwrap().clear();
                engine.inner_mut().core.tls = None;
                let (client_io, _server_io) = MemoryDuplex::pair();
                let obs = engine.inner.begin_connection_observation();
                let err = rt
                    .block_on(engine.inner.connect_tls_with_hint_observed_with_owner(
                        wrap(client_io),
                        "localhost",
                        ProtocolHint::Auto,
                        obs,
                        TaskGroup::default(),
                        None,
                    ))
                    .err()
                    .expect("missing TLS connector must fail");
                assert!(matches!(err, AioductError::Tls(_)));
                {
                    let recorded = events.lock().unwrap();
                    assert_eq!(recorded.len(), 2, "unexpected events: {recorded:?}");
                    assert_eq!(recorded[0], "started:TlsHandshake");
                    assert!(
                        recorded[1].starts_with("failed:")
                            && recorded[1].contains("no TLS connector configured")
                    );
                }
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, MemoryDuplex>(
                    rt,
                    fixture.clone(),
                    |s| s,
                    |io, cfg, delay| {
                        FakeRuntime::spawn_send(drive_tls_server::<FakeRuntime>(io, cfg, delay))
                    },
                    |mut io, bytes| {
                        FakeRuntime::spawn_send(async move {
                            let _ = io.write_all_bytes(bytes).await;
                            let mut buf = [0u8; 256];
                            while io.read_chunk(&mut buf).await.unwrap_or(0) > 0 {}
                        });
                    },
                    false,
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(
                    rt,
                    fixture,
                    LocalStream::new,
                    |io, cfg, delay| {
                        FakeLocalRuntime::spawn_local(drive_tls_server::<FakeLocalRuntime>(
                            io, cfg, delay,
                        ));
                    },
                    |mut io, bytes| {
                        FakeLocalRuntime::spawn_local(async move {
                            let _ = io.write_all_bytes(bytes).await;
                            let mut buf = [0u8; 256];
                            while io.read_chunk(&mut buf).await.unwrap_or(0) > 0 {}
                        });
                    },
                    true,
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[test]
        fn probe_connect_protocol_downgrade_reports_protocol_error_in_one_or_two_frames() {
            // Single SETTINGS frame with SETTINGS_ENABLE_CONNECT_PROTOCOL 1 -> 0.
            const ONE_FRAME: &[u8] = &[
                0, 0, 12, 4, 0, 0, 0, 0, 0, // header: len=12, SETTINGS
                0, 8, 0, 0, 0, 1, // ENABLE_CONNECT_PROTOCOL = 1
                0, 8, 0, 0, 0, 0, // ENABLE_CONNECT_PROTOCOL = 0
            ];
            // Two consecutive SETTINGS frames: 1 then 0.
            const FRAME_ENABLE: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 1];
            const FRAME_DISABLE: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0];

            fn run<R, M, S>(rt: &FakeHandle, wrap: impl Fn(MemoryDuplex) -> S)
            where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let (engine, events) = build_engine::<R, M>(
                    Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                );
                let two_frames_coalesced = [FRAME_ENABLE, FRAME_DISABLE].concat();

                // One-frame coalesced, one-frame split, two-frame coalesced,
                // and two-frame split across separate reads must all reject
                // with identical PROTOCOL_ERROR (code 1), never ConnectionClosed.
                let cases: [(&str, Vec<&[u8]>); 4] = [
                    ("one-frame-coalesced", vec![ONE_FRAME]),
                    ("one-frame-split", vec![&ONE_FRAME[..15], &ONE_FRAME[15..]]),
                    ("two-frame-coalesced", vec![&two_frames_coalesced]),
                    ("two-frame-split", vec![FRAME_ENABLE, FRAME_DISABLE]),
                ];
                for (label, chunks) in cases {
                    events.lock().unwrap().clear();
                    let (client_io, mut peer) = MemoryDuplex::pair();
                    let group = TaskGroup::default();
                    let mut probe = pin!(
                        engine.connect_h2_prior_knowledge_confirmed_with_observation(
                            wrap(client_io),
                            engine.begin_connection_observation(),
                            group.clone(),
                        )
                    );
                    assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                    for chunk in chunks {
                        rt.block_on(peer.write_all_bytes(chunk)).unwrap();
                        rt.run_until_stalled();
                    }
                    let err = rt
                        .block_on(probe)
                        .err()
                        .expect("downgrade must reject probe");
                    assert!(
                        matches!(
                            err.http_protocol(),
                            Some(HttpProtocolError::Http2Protocol {
                                reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
                                ..
                            })
                        ),
                        "{label}: expected PROTOCOL_ERROR (code 1), got {err:?}"
                    );
                    assert!(is_ready_now(group.drained()), "{label}: group must drain");
                    assert_eq!(
                        *events.lock().unwrap(),
                        [format!("failed:{err}")],
                        "{label}: observer mismatch"
                    );
                }
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, MemoryDuplex>(rt, |s| s);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(rt, LocalStream::new);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[test]
        fn probe_samples_io_error_timestamp_before_formatting_crosses_deadline() {
            struct ClockAdvancingPayload {
                clock: FakeClock,
                advance_by: Duration,
            }

            impl fmt::Debug for ClockAdvancingPayload {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("clock-advancing-io-error")
                }
            }

            impl fmt::Display for ClockAdvancingPayload {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.clock.advance(self.advance_by);
                    f.write_str("slow formatted transport error")
                }
            }

            impl std::error::Error for ClockAdvancingPayload {}

            #[derive(Default)]
            struct FaultTriggerInner {
                read_kind: Option<io::ErrorKind>,
                write_kind: Option<io::ErrorKind>,
                read_waker: Option<Waker>,
            }

            #[derive(Clone, Default)]
            struct FaultTrigger(Arc<Mutex<FaultTriggerInner>>);

            impl FaultTrigger {
                fn inject_read(&self, kind: io::ErrorKind) {
                    let waker = {
                        let mut guard = self.0.lock().unwrap();
                        guard.read_kind = Some(kind);
                        guard.read_waker.take()
                    };
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                }

                fn inject_write(&self, kind: io::ErrorKind) {
                    self.0.lock().unwrap().write_kind = Some(kind);
                }

                fn take_read_or_register(&self, waker: &Waker) -> Option<io::ErrorKind> {
                    let mut guard = self.0.lock().unwrap();
                    if let Some(kind) = guard.read_kind.take() {
                        return Some(kind);
                    }
                    guard.read_waker = Some(waker.clone());
                    None
                }

                fn take_write(&self) -> Option<io::ErrorKind> {
                    self.0.lock().unwrap().write_kind.take()
                }
            }

            struct FaultClockStream {
                inner: MemoryDuplex,
                clock: FakeClock,
                advance_on_fmt: Duration,
                trigger: FaultTrigger,
            }

            impl PollRead for FaultClockStream {
                fn poll_read(
                    &mut self,
                    cx: &mut Context<'_>,
                    buf: &mut [u8],
                ) -> Poll<io::Result<ReadStatus>> {
                    if buf.is_empty() {
                        return Poll::Ready(Err(empty_read_buf_error()));
                    }
                    if let Some(kind) = self.trigger.take_read_or_register(cx.waker()) {
                        return Poll::Ready(Err(io::Error::new(
                            kind,
                            ClockAdvancingPayload {
                                clock: self.clock.clone(),
                                advance_by: self.advance_on_fmt,
                            },
                        )));
                    }
                    self.inner.poll_read(cx, buf)
                }
            }

            impl PollWrite for FaultClockStream {
                fn poll_write(
                    &mut self,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    if let Some(kind) = self.trigger.take_write() {
                        return Poll::Ready(Err(io::Error::new(
                            kind,
                            ClockAdvancingPayload {
                                clock: self.clock.clone(),
                                advance_by: self.advance_on_fmt,
                            },
                        )));
                    }
                    self.inner.poll_write(cx, buf)
                }

                fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    self.inner.poll_flush(cx)
                }

                fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    self.inner.poll_shutdown(cx)
                }
            }

            const SERVER_SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

            fn run<R, M, S>(rt: &FakeHandle, wrap: impl Fn(FaultClockStream) -> S)
            where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, RecordingObserver> + ConnectProtocolMode<R, S>,
            {
                let (engine, _events) = build_engine::<R, M>(Interest::CONNECTION_ESTABLISHMENT);

                // Read error at 199 ms whose Display formatting advances clock to 205 ms
                // must preserve ConnectionReset; same error first observed at 200 ms must time out.
                for (observe_ms, expect_timeout) in [(199, false), (200, true)] {
                    let (client_io, _peer) = MemoryDuplex::pair();
                    let trigger = FaultTrigger::default();
                    let stream = FaultClockStream {
                        inner: client_io,
                        clock: rt.clock(),
                        advance_on_fmt: Duration::from_millis(6),
                        trigger: trigger.clone(),
                    };
                    let group = TaskGroup::default();
                    let mut probe = pin!(
                        engine.connect_h2_prior_knowledge_confirmed_with_observation(
                            wrap(stream),
                            engine.begin_connection_observation(),
                            group.clone(),
                        )
                    );
                    assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                    rt.advance(Duration::from_millis(observe_ms));
                    trigger.inject_read(io::ErrorKind::ConnectionReset);
                    rt.run_until_stalled();
                    let err = rt.block_on(probe).err().expect("probe must fail");
                    if expect_timeout {
                        assert!(
                            err.is_timeout(),
                            "read error at {observe_ms}ms must time out, got {err:?}"
                        );
                    } else {
                        assert!(
                            !err.is_timeout(),
                            "timely read error at {observe_ms}ms must not be overwritten by timeout: {err:?}"
                        );
                        assert_eq!(
                            err.http_protocol().and_then(HttpProtocolError::io_kind),
                            Some(io::ErrorKind::ConnectionReset),
                            "{err:?}"
                        );
                    }
                    assert!(is_ready_now(group.drained()));
                }

                // Write error on SETTINGS ACK at 199 ms whose Display advances clock to 205 ms
                // must preserve BrokenPipe; same write error at 200 ms must time out.
                for (observe_ms, expect_timeout) in [(199, false), (200, true)] {
                    let (client_io, mut peer) = MemoryDuplex::pair();
                    let trigger = FaultTrigger::default();
                    let stream = FaultClockStream {
                        inner: client_io,
                        clock: rt.clock(),
                        advance_on_fmt: Duration::from_millis(6),
                        trigger: trigger.clone(),
                    };
                    let group = TaskGroup::default();
                    let mut probe = pin!(
                        engine.connect_h2_prior_knowledge_confirmed_with_observation(
                            wrap(stream),
                            engine.begin_connection_observation(),
                            group.clone(),
                        )
                    );
                    assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                    rt.advance(Duration::from_millis(observe_ms));
                    trigger.inject_write(io::ErrorKind::BrokenPipe);
                    rt.block_on(peer.write_all_bytes(SERVER_SETTINGS_FRAME))
                        .unwrap();
                    rt.run_until_stalled();
                    let err = rt.block_on(probe).err().expect("probe must fail");
                    if expect_timeout {
                        assert!(
                            err.is_timeout(),
                            "write error at {observe_ms}ms must time out, got {err:?}"
                        );
                    } else {
                        assert!(
                            !err.is_timeout(),
                            "timely write error at {observe_ms}ms must not be overwritten by timeout: {err:?}"
                        );
                        assert_eq!(
                            err.http_protocol().and_then(HttpProtocolError::io_kind),
                            Some(io::ErrorKind::BrokenPipe),
                            "{err:?}"
                        );
                    }
                    assert!(is_ready_now(group.drained()));
                }
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, FaultClockStream>(rt, |s| s);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<FaultClockStream>>(
                    rt,
                    LocalStream::new,
                );
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[test]
        fn probe_closing_before_or_during_established_rejects_and_reports_cleanly() {
            const SERVER_SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
            const GOAWAY_CALM: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11];

            type EstablishedHook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

            #[derive(Clone, Default)]
            struct HookedObserver {
                events: Arc<Mutex<Vec<String>>>,
                on_established: EstablishedHook,
            }

            impl HookedObserver {
                fn set_on_established(&self, hook: impl FnOnce() + Send + 'static) {
                    *self.on_established.lock().unwrap() = Some(Box::new(hook));
                }

                fn events_snapshot(&self) -> Vec<String> {
                    self.events.lock().unwrap().clone()
                }

                fn clear_events(&self) {
                    self.events.lock().unwrap().clear();
                }
            }

            impl Observer for HookedObserver {
                type Context = ();
                type Observation = NoopRequestObservation;
                type ConnectionObservation = Self;

                fn begin(
                    &self,
                    _: RequestInfo<'_>,
                    _: Option<()>,
                ) -> (Interest, Self::Observation) {
                    (Interest::EMPTY, NoopRequestObservation)
                }

                fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                    (
                        Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                        self.clone(),
                    )
                }
            }

            impl ConnectionObservation for HookedObserver {
                fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
                    match event {
                        ConnectionObservationEvent::Established { version, .. } => {
                            self.events
                                .lock()
                                .unwrap()
                                .push(format!("established:{version:?}"));
                            if let Some(cb) = self.on_established.lock().unwrap().take() {
                                cb();
                            }
                        }
                        ConnectionObservationEvent::EstablishmentFailed { error, .. } => {
                            self.events.lock().unwrap().push(format!("failed:{error}"));
                        }
                        ConnectionObservationEvent::Closed { error, .. } => {
                            let label = match error {
                                Some(err) => format!("closed:err:{err}"),
                                None => "closed:ok".to_owned(),
                            };
                            self.events.lock().unwrap().push(label);
                        }
                        _ => {}
                    }
                }
            }

            fn run<R, M, S>(rt: &FakeHandle, wrap: impl Fn(MemoryDuplex) -> S)
            where
                R: RuntimeCompletion,
                S: PollRead + PollWrite + Unpin + 'static,
                M: EngineMode<R, NoopConnector, HookedObserver> + ConnectProtocolMode<R, S>,
            {
                let observer = HookedObserver::default();
                let engine = HttpEngineBuilder::<R, _, _, M>::new(NoopConnector)
                    .observer(observer.clone())
                    .build()
                    .unwrap();

                // 1. Peer sends SETTINGS + GOAWAY before `observe_established()` runs:
                //    probe fails with `EstablishmentFailed` (no `Established`) and drains.
                let (client_io, mut peer) = MemoryDuplex::pair();
                let group = TaskGroup::default();
                let mut probe = pin!(
                    engine
                        .inner
                        .connect_h2_prior_knowledge_confirmed_with_observation(
                            wrap(client_io),
                            engine.inner.begin_connection_observation(),
                            group.clone(),
                        )
                );
                assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                rt.block_on(peer.write_all_bytes(SERVER_SETTINGS_FRAME))
                    .unwrap();
                rt.run_until_stalled();
                // Wait for SETTINGS to be accepted in control, then send GOAWAY
                // before `probe` is polled again.
                rt.block_on(peer.write_all_bytes(GOAWAY_CALM)).unwrap();
                rt.run_until_stalled();
                let err = rt
                    .block_on(probe)
                    .err()
                    .expect("probe closing before Established must reject");
                assert!(
                    err.http_protocol()
                        .is_some_and(HttpProtocolError::is_remote_h2_goaway),
                    "expected GOAWAY error, got {err:?}"
                );
                assert!(is_ready_now(group.drained()));
                let recorded = observer.events_snapshot();
                assert_eq!(recorded.len(), 1, "unexpected events: {recorded:?}");
                assert!(recorded[0].starts_with("failed:"), "{recorded:?}");

                // 2. Peer closes INSIDE `on_connection(Established)`:
                //    probe rejects (does not return dead connection / cache SupportsH2c),
                //    emits `[established, closed]` exactly once, and drains `group`.
                observer.clear_events();
                let (client_io, mut peer) = MemoryDuplex::pair();
                let close_peer = client_io.close_peer_handle();
                observer.set_on_established(move || {
                    close_peer();
                    FakeHandle::run_current_until_stalled();
                });
                let group = TaskGroup::default();
                let mut probe = pin!(
                    engine
                        .inner
                        .connect_h2_prior_knowledge_confirmed_with_observation(
                            wrap(client_io),
                            engine.inner.begin_connection_observation(),
                            group.clone(),
                        )
                );
                assert!(rt.poll_until_stalled(probe.as_mut()).is_pending());
                rt.block_on(peer.write_all_bytes(SERVER_SETTINGS_FRAME))
                    .unwrap();
                let err = rt
                    .block_on(probe)
                    .err()
                    .expect("probe closing during Established must reject");
                assert!(err.http_protocol().is_some(), "{err:?}");
                assert!(is_ready_now(group.drained()));
                assert_eq!(
                    observer.events_snapshot(),
                    vec!["established:HTTP/2.0", "closed:ok"]
                );
            }

            FakeRuntime::enter(|rt| {
                run::<FakeRuntime, SendMode, MemoryDuplex>(rt, |s| s);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
            FakeLocalRuntime::enter(|rt| {
                run::<FakeLocalRuntime, LocalMode, LocalStream<MemoryDuplex>>(rt, LocalStream::new);
                rt.run_until_stalled();
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(rt.pending_tasks(), 0);
            });
        }

        #[test]
        fn protocol_connect_futures_defer_clock_anchoring_until_first_poll() {
            // Constructing connect futures on an unentered FakeRuntime/FakeLocalRuntime
            // engine outside `::enter(...)` must not eagerly call `R::now()`, and a
            // missing TLS connector must fail without reading the runtime clock.
            #[cfg_attr(not(feature = "rustls"), allow(unused_mut))]
            let mut send_engine =
                HttpEngineBuilder::<FakeRuntime, NoopConnector, _, SendMode>::new(NoopConnector)
                    .build()
                    .unwrap();
            #[cfg(feature = "rustls")]
            {
                send_engine.inner_mut().core.tls = None;
            }
            let (s1, _p1) = MemoryDuplex::pair();
            let (s2, _p2) = MemoryDuplex::pair();
            let (s3, _p3) = MemoryDuplex::pair();
            let h1_fut =
                send_engine
                    .inner
                    .connect_h1_with_observation(s1, None, TaskGroup::default());
            let h2_fut = send_engine.inner.handshake_h2(
                s2,
                None,
                H2PeerSettingsRequirement::NotRequired,
                TaskGroup::default(),
            );
            let mut tls_fut = pin!(send_engine.inner.connect_tls_with_hint_observed_with_owner(
                s3,
                "localhost",
                ProtocolHint::Auto,
                None,
                TaskGroup::default(),
                None,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                tls_fut.as_mut().poll(&mut cx),
                Poll::Ready(Err(_))
            ));
            FakeRuntime::enter(|rt| {
                let h1 = rt.block_on(h1_fut).expect("lazy H1 future must connect");
                let h2 = rt.block_on(h2_fut).expect("lazy H2 future must connect");
                drop(h1);
                drop(h2);
                rt.run_until_stalled();
            });

            #[cfg_attr(not(feature = "rustls"), allow(unused_mut))]
            let mut local_engine =
                HttpEngineBuilder::<FakeLocalRuntime, NoopConnector, _, LocalMode>::new(
                    NoopConnector,
                )
                .build()
                .unwrap();
            #[cfg(feature = "rustls")]
            {
                local_engine.inner_mut().core.tls = None;
            }
            let (l1, _lp1) = MemoryDuplex::pair();
            let (l2, _lp2) = MemoryDuplex::pair();
            let (l3, _lp3) = MemoryDuplex::pair();
            let lh1_fut = local_engine.inner.connect_h1_with_observation(
                LocalStream::new(l1),
                None,
                TaskGroup::default(),
            );
            let lh2_fut = local_engine.inner.handshake_h2(
                LocalStream::new(l2),
                None,
                H2PeerSettingsRequirement::NotRequired,
                TaskGroup::default(),
            );
            let mut ltls_fut = pin!(
                local_engine
                    .inner
                    .connect_tls_with_hint_observed_with_owner(
                        LocalStream::new(l3),
                        "localhost",
                        ProtocolHint::Auto,
                        None,
                        TaskGroup::default(),
                        None,
                    )
            );
            assert!(matches!(
                ltls_fut.as_mut().poll(&mut cx),
                Poll::Ready(Err(_))
            ));
            FakeLocalRuntime::enter(|rt| {
                let h1 = rt.block_on(lh1_fut).expect("lazy local H1 must connect");
                let h2 = rt.block_on(lh2_fut).expect("lazy local H2 must connect");
                drop(h1);
                drop(h2);
                rt.run_until_stalled();
            });
        }
    }
}
