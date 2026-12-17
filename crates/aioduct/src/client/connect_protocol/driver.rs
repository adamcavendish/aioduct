use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "rustls")]
use std::time::Instant;

use hyper::client::conn::http1;
use hyper::rt::{Read, Write};

use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::error::AioductError;
use crate::observer::transport::{LocalTransportObservation, ObservedIo, SendTransportObservation};
use crate::observer::{ConnectionObservationOwner, LocalConnectionObservationOwner, Observer};
use crate::pool::{PooledConnection, ProtocolHint};
use crate::runtime::executor::{completion_executor, poll_executor};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};
#[cfg(feature = "rustls")]
use crate::tls::{RustlsConnector, TlsConnect, TlsConnectLocal, TlsStream};
use crate::upgrade::LocalH1Handoff;

use super::super::connection_lifecycle::observe_h2_closed;
use super::super::h2_peer_settings::{H2PeerSettingsRequirement, observe_h2_frames};
use super::super::{HttpEngineLocal, HttpEngineSend};
#[cfg(not(feature = "rustls"))]
use super::fail_tls_feature_missing;
#[cfg(feature = "rustls")]
use super::{
    NegotiatedTlsProtocol, PeerChainCapture, ProtocolObservation, attach_tls_metadata,
    fail_establishment, finish_tls_handshake, peer_chain_capture_policy, prepare_tls_connector,
};
use super::{attach_local_observation, configure_h2_builder, fail_group_establishment};

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineSend<R, C, O>
where
    O: Observer + Send + Sync + 'static,
    O::ConnectionObservation: Send + Sync,
{
    pub(in crate::client) fn begin_connection_observation(
        &self,
    ) -> Option<ConnectionObservationOwner> {
        ConnectionObservationOwner::send(&*self.observer)
    }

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
        if let Some(transport) = observation.as_ref().and_then(SendTransportObservation::new) {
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
        transport: Option<SendTransportObservation>,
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
        let mut pooled = PooledConnection::new_h1_with_observation(sender, observation)
            .with_created_at(R::now());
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

        let mut pooled = PooledConnection::new_h2_with_observation(sender, observation)
            .with_created_at(R::now());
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
            observation.emit_tls_phase_started();
        }

        #[cfg(feature = "tracing")]
        tracing::trace!(host = host, "tls.handshake.start");

        let tls_start = Instant::now();
        let tls_connector = prepare_tls_connector(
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
        let completed = finish_tls_handshake(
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
        Err(fail_tls_feature_missing(observation.as_ref()))
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: Observer + 'static,
{
    pub(in crate::client) fn begin_connection_observation(
        &self,
    ) -> Option<LocalConnectionObservationOwner> {
        LocalConnectionObservationOwner::local(&*self.observer)
    }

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
        observation: Option<LocalConnectionObservationOwner>,
        group: TaskGroup,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
    {
        if let Some(transport) = observation
            .as_ref()
            .and_then(LocalTransportObservation::new)
        {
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
        observation: Option<LocalConnectionObservationOwner>,
        transport: Option<LocalTransportObservation>,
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
        let mut pooled = PooledConnection::new_h1(sender).with_created_at(R::now());
        pooled.local_h1_handoff = Some(handoff.clone());
        attach_local_observation(&mut pooled, observation);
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
        observation: Option<LocalConnectionObservationOwner>,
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
        observation: Option<LocalConnectionObservationOwner>,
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

        let mut pooled = PooledConnection::new_h2(sender).with_created_at(R::now());
        attach_local_observation(&mut pooled, observation);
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
        observation: Option<LocalConnectionObservationOwner>,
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
        observation: Option<LocalConnectionObservationOwner>,
        group: TaskGroup,
        on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
        F: FnOnce(&TlsStream<S>, Duration),
    {
        if let Some(observation) = observation.as_ref() {
            observation.emit_tls_phase_started();
        }

        #[cfg(feature = "tracing")]
        tracing::trace!(host = host, "tls.handshake.start");

        let tls_start = Instant::now();
        let tls_connector = prepare_tls_connector(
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
        let completed = finish_tls_handshake(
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
        observation: Option<LocalConnectionObservationOwner>,
        _group: TaskGroup,
        _on_tls_complete: F,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError>
    where
        S: Read + Write + Unpin + 'static,
        F: FnOnce(&(), Duration),
    {
        Err(fail_tls_feature_missing(observation.as_ref()))
    }
}
