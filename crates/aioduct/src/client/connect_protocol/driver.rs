use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "rustls")]
use std::time::Instant;

use hyper::client::conn::http1;
use hyper::rt::{Read, Write};

use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::error::AioductError;
use crate::mode::ExecutionMode;
#[cfg(feature = "rustls")]
use crate::observer::ConnectionEstablishmentPhase;
use crate::observer::transport::{ObservedIo, TransportObservation};
use crate::observer::{ConnectionObservationOwner, Observer};
use crate::pool::{PooledConnection, ProtocolHint};
use crate::runtime::executor::{completion_executor, poll_executor};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};
#[cfg(feature = "rustls")]
use crate::tls::{RustlsConnector, TlsConnect, TlsConnectLocal, TlsStream};
use crate::upgrade::LocalH1Handoff;

use super::super::connection_lifecycle::observe_h2_closed;
use super::super::h2_peer_settings::{H2PeerSettingsRequirement, observe_h2_frames};
use super::super::{HttpEngine, HttpEngineLocal, HttpEngineSend};
use super::configure_h2_builder;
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

impl<R, C, O: Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    pub(in crate::client) fn begin_connection_observation(
        &self,
    ) -> Option<ConnectionObservationOwner> {
        ConnectionObservationOwner::new(&*self.observer)
    }
}

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> HttpEngineSend<R, C, O> {
    #[cfg(all(test, feature = "tokio"))]
    pub(in crate::client) async fn connect_plaintext_with_hint<S>(
        &self,
        stream: S,
        force_h2c: bool,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.connect_plaintext_with_hint_observed(
            stream,
            force_h2c,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    #[cfg(any(
        all(test, feature = "tokio"),
        all(unix, any(feature = "tokio", feature = "smol"))
    ))]
    pub(in crate::client) async fn connect_plaintext_with_hint_observed<S>(
        &self,
        stream: S,
        force_h2c: bool,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        if force_h2c {
            self.connect_h2_prior_knowledge_with_observation(stream, observation, group)
                .await
        } else {
            self.connect_h1_with_observation(stream, observation, group)
                .await
        }
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) async fn connect_h1<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.connect_h1_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    pub(crate) async fn connect_h1_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        if let Some(transport) = observation.as_ref().and_then(TransportObservation::new) {
            let stream = ObservedIo::new(stream, transport.clone());
            self.handshake_h1(stream, observation, Some(transport), group)
                .await
        } else {
            self.handshake_h1(stream, observation, None, group).await
        }
    }

    async fn handshake_h1<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        transport: Option<TransportObservation>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let (sender, conn) = match http1::handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                return Err(
                    fail_group_establishment(&group, observation.as_ref(), error.into()).await,
                );
            }
        };
        let mut pooled = PooledConnection::new_h1_with_observation(sender, observation, R::now());
        pooled.observe_established();
        if let Some(transport) = &transport {
            transport.established();
        }
        let driver = group.track(async move {
            let error = conn.with_upgrades().await.err().map(AioductError::from);
            if let Some(transport) = transport {
                transport.driver_ended(error);
            }
        });
        if let Some(driver) = driver {
            R::spawn_send(driver);
        }
        pooled.task_group = Some(group);
        close_guard.disarm();
        Ok(pooled)
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(in crate::client) async fn connect_h2_prior_knowledge<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.connect_h2_prior_knowledge_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    pub(crate) async fn connect_h2_prior_knowledge_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.handshake_h2(
            stream,
            observation,
            H2PeerSettingsRequirement::NotRequired,
            group,
        )
        .await
    }

    pub(in crate::client) async fn handshake_h2<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let builder = configure_h2_builder(
            group.executor(poll_executor::<R>()),
            self.core.http2.as_ref(),
        );
        let exit = group.register_h2_driver();
        let (stream, confirmation) =
            observe_h2_frames(stream, self.core.http2.as_ref(), settings, exit.state());
        let (sender, mut conn) = match builder.handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                return Err(
                    fail_group_establishment(&group, observation.as_ref(), error.into()).await,
                );
            }
        };
        if let Some(confirmation) = confirmation {
            // Poll the driver locally until the policy-required SETTINGS preface
            // arrives. No association or lifecycle is published before acceptance.
            if let Err(error) = confirmation.accept_with_driver::<R, _>(&mut conn).await {
                drop(conn);
                return Err(fail_group_establishment(&group, observation.as_ref(), error).await);
            }
        }

        let mut pooled = PooledConnection::new_h2_with_observation(sender, observation, R::now());
        pooled.observe_established();
        let metrics = Arc::clone(&pooled.metrics);
        let driver = group.track(async move {
            let error = conn.await.err().map(AioductError::from);
            observe_h2_closed(exit, &metrics, error);
        });
        if let Some(driver) = driver {
            R::spawn_send(driver);
        }
        pooled.task_group = Some(group);
        close_guard.disarm();
        Ok(pooled)
    }

    pub(crate) async fn connect_h2_prior_knowledge_confirmed_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.handshake_h2(
            stream,
            observation,
            H2PeerSettingsRequirement::Required,
            group,
        )
        .await
    }

    #[cfg(all(test, feature = "rustls", feature = "tokio"))]
    pub(in crate::client) async fn connect_tls<S>(
        &self,
        tcp_stream: S,
        host: &str,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
    {
        self.connect_tls_with_hint_observed_with_owner(
            tcp_stream,
            host,
            ProtocolHint::Auto,
            self.begin_connection_observation(),
            TaskGroup::default(),
            |_, _| {},
        )
        .await
    }

    #[cfg(feature = "rustls")]
    pub(in crate::client) async fn connect_tls_with_hint_observed_with_owner<S, F>(
        &self,
        tcp_stream: S,
        host: &str,
        protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
        F: FnOnce(&TlsStream<S>, Duration),
    {
        if let Some(observation) = observation.as_ref() {
            observation
                .emit_establishment_phase_started(ConnectionEstablishmentPhase::TlsHandshake);
        }

        #[cfg(feature = "tracing")]
        tracing::trace!(host = host, "tls.handshake.start");

        let tls_start = Instant::now();
        let tls_connector = prepare_tls_connector_observed(
            self.core.tls.as_deref(),
            protocol_hint,
            observation.as_ref(),
        )?;

        let tls_stream =
            <RustlsConnector as TlsConnect<S>>::connect(&tls_connector, host, tcp_stream)
                .await
                .map_err(|error| {
                    #[cfg(feature = "tracing")]
                    tracing::trace!(host = host, error = %error, "tls.handshake.error");
                    fail_establishment(observation.as_ref(), AioductError::Tls(Box::new(error)))
                })?;

        let tls_duration = tls_start.elapsed();
        on_tls_complete(&tls_stream, tls_duration);

        let peer_chain_capture =
            peer_chain_capture_policy(self.core.connection_coalescing, self.core.tls.as_deref());
        let completed = finish_tls_handshake_observed(
            &tls_stream,
            host,
            protocol_hint,
            tls_duration,
            peer_chain_capture,
            observation.as_ref(),
        )?;

        let mut pooled = match completed.protocol {
            NegotiatedTlsProtocol::Http2 => {
                self.handshake_h2(
                    tls_stream,
                    observation,
                    H2PeerSettingsRequirement::NotRequired,
                    group,
                )
                .await?
            }
            NegotiatedTlsProtocol::Http1 => {
                self.connect_h1_with_observation(tls_stream, observation, group)
                    .await?
            }
        };
        attach_tls_metadata(&mut pooled, completed);
        Ok(pooled)
    }

    #[cfg(not(feature = "rustls"))]
    pub(in crate::client) async fn connect_tls_with_hint_observed_with_owner<S, F>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        _group: TaskGroup,
        _on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError>
    where
        S: Read + Write + Send + Unpin + 'static,
        F: FnOnce(&(), Duration),
    {
        Err(tls_feature_missing_observed(observation.as_ref()))
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> HttpEngineLocal<R, C, O> {
    #[cfg(all(test, feature = "compio"))]
    pub(in crate::client) async fn connect_plaintext_local_with_hint<S>(
        &self,
        stream: S,
        force_h2c: bool,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        let observation = self.begin_connection_observation();
        if force_h2c {
            self.connect_h2_prior_knowledge_local_with_observation(
                stream,
                observation,
                TaskGroup::default(),
            )
            .await
        } else {
            self.connect_h1_local_with_observation(stream, observation, TaskGroup::default())
                .await
        }
    }

    #[cfg(all(test, feature = "compio"))]
    pub(in crate::client) async fn connect_h1_local<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        self.connect_h1_local_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    pub(crate) async fn connect_h1_local_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        if let Some(transport) = observation.as_ref().and_then(TransportObservation::new) {
            let stream = ObservedIo::new(stream, transport.clone());
            self.handshake_h1_local(stream, observation, Some(transport), group)
                .await
        } else {
            self.handshake_h1_local(stream, observation, None, group)
                .await
        }
    }

    async fn handshake_h1_local<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        transport: Option<TransportObservation>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let (sender, conn) = match http1::handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                return Err(
                    fail_group_establishment(&group, observation.as_ref(), error.into()).await,
                );
            }
        };

        let handoff = LocalH1Handoff::default();
        let mut pooled = PooledConnection::new_h1_with_observation(sender, observation, R::now());
        pooled.local_h1_handoff = Some(handoff.clone());
        pooled.observe_established();
        if let Some(transport) = &transport {
            transport.established();
        }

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
            R::spawn_local(driver);
        }
        pooled.task_group = Some(group);
        close_guard.disarm();

        Ok(pooled)
    }

    #[cfg(all(test, feature = "compio"))]
    pub(in crate::client) async fn connect_h2_prior_knowledge_local<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        self.connect_h2_prior_knowledge_local_with_observation(
            stream,
            self.begin_connection_observation(),
            TaskGroup::default(),
        )
        .await
    }

    pub(in crate::client) async fn connect_h2_prior_knowledge_local_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        self.handshake_h2_local(
            stream,
            observation,
            H2PeerSettingsRequirement::NotRequired,
            group,
        )
        .await
    }

    pub(in crate::client) async fn handshake_h2_local<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let builder = configure_h2_builder(
            group.executor(completion_executor::<R>()),
            self.core.http2.as_ref(),
        );
        let exit = group.register_h2_driver();
        let (stream, confirmation) =
            observe_h2_frames(stream, self.core.http2.as_ref(), settings, exit.state());
        let (sender, mut conn) = match builder.handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                return Err(
                    fail_group_establishment(&group, observation.as_ref(), error.into()).await,
                );
            }
        };
        if let Some(confirmation) = confirmation {
            // Poll the driver locally until the policy-required SETTINGS preface
            // arrives. No association or lifecycle is published before acceptance.
            if let Err(error) = confirmation.accept_with_driver::<R, _>(&mut conn).await {
                drop(conn);
                return Err(fail_group_establishment(&group, observation.as_ref(), error).await);
            }
        }

        let mut pooled = PooledConnection::new_h2_with_observation(sender, observation, R::now());
        pooled.observe_established();
        let metrics = Arc::clone(&pooled.metrics);
        let driver = group.track(async move {
            let error = conn.await.err().map(AioductError::from);
            observe_h2_closed(exit, &metrics, error);
        });
        if let Some(driver) = driver {
            R::spawn_local(driver);
        }
        pooled.task_group = Some(group);
        close_guard.disarm();
        Ok(pooled)
    }

    pub(crate) async fn connect_h2_prior_knowledge_local_confirmed_with_observation<S>(
        &self,
        stream: S,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        self.handshake_h2_local(
            stream,
            observation,
            H2PeerSettingsRequirement::Required,
            group,
        )
        .await
    }

    #[cfg(all(test, feature = "rustls", feature = "compio"))]
    pub(in crate::client) async fn connect_tls_local<S>(
        &self,
        tcp_stream: S,
        host: &str,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        self.connect_tls_local_with_hint_observed_with_owner(
            tcp_stream,
            host,
            ProtocolHint::Auto,
            self.begin_connection_observation(),
            TaskGroup::default(),
            |_, _| {},
        )
        .await
    }

    #[cfg(feature = "rustls")]
    pub(in crate::client) async fn connect_tls_local_with_hint_observed_with_owner<S, F>(
        &self,
        tcp_stream: S,
        host: &str,
        protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        group: TaskGroup,
        on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
        F: FnOnce(&TlsStream<S>, Duration),
    {
        if let Some(observation) = observation.as_ref() {
            observation
                .emit_establishment_phase_started(ConnectionEstablishmentPhase::TlsHandshake);
        }

        #[cfg(feature = "tracing")]
        tracing::trace!(host = host, "tls.handshake.start");

        let tls_start = Instant::now();
        let tls_connector = prepare_tls_connector_observed(
            self.core.tls.as_deref(),
            protocol_hint,
            observation.as_ref(),
        )?;

        let tls_stream = <RustlsConnector as TlsConnectLocal<S>>::connect_local(
            &tls_connector,
            host,
            tcp_stream,
        )
        .await
        .map_err(|error| {
            #[cfg(feature = "tracing")]
            tracing::trace!(host = host, error = %error, "tls.handshake.error");
            fail_establishment(observation.as_ref(), AioductError::Tls(Box::new(error)))
        })?;

        let tls_duration = tls_start.elapsed();
        on_tls_complete(&tls_stream, tls_duration);

        // LocalMode does not perform HTTP/2 connection coalescing.
        let completed = finish_tls_handshake_observed(
            &tls_stream,
            host,
            protocol_hint,
            tls_duration,
            PeerChainCapture::Skip,
            observation.as_ref(),
        )?;

        let mut pooled = match completed.protocol {
            NegotiatedTlsProtocol::Http2 => {
                self.handshake_h2_local(
                    tls_stream,
                    observation,
                    H2PeerSettingsRequirement::NotRequired,
                    group,
                )
                .await?
            }
            NegotiatedTlsProtocol::Http1 => {
                self.connect_h1_local_with_observation(tls_stream, observation, group)
                    .await?
            }
        };
        attach_tls_metadata(&mut pooled, completed);
        Ok(pooled)
    }

    #[cfg(not(feature = "rustls"))]
    pub(in crate::client) async fn connect_tls_local_with_hint_observed_with_owner<S, F>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
        observation: Option<ConnectionObservationOwner>,
        _group: TaskGroup,
        _on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
        F: FnOnce(&(), Duration),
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
                ConnectionObservationEvent::Established {
                    connection,
                    version,
                    ..
                } => format!("established:{connection:?}:{version:?}"),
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
        let err = fail_establishment(Some(&obs), AioductError::Tls("boom".into()));
        assert!(matches!(err, AioductError::Tls(_)));
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].starts_with("failed:") && recorded[0].contains("boom"));
    }

    #[test]
    fn fail_establishment_with_none_observer_passes_error_through() {
        let err = fail_establishment(None, AioductError::Tls("boom".into()));
        assert!(matches!(err, AioductError::Tls(_)));
    }

    #[test]
    fn fail_establishment_respects_connection_establishment_interest() {
        let (lifecycle_only, suppressed_events) =
            RecordingObserver::new(Interest::CONNECTION_LIFECYCLE);
        let suppressed = ConnectionObservationOwner::new(&lifecycle_only).unwrap();
        let _ = fail_establishment(Some(&suppressed), AioductError::Tls("suppressed".into()));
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
            AioductError::Tls("handshake failed".into()),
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
            AioductError::Tls("no observer".into()),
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
}
