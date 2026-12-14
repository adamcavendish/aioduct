#[cfg(all(test, feature = "compio"))]
use std::future::Future;
#[cfg(all(test, feature = "compio"))]
use std::pin::Pin;

use crate::body::RequestBodyLocal;
use crate::error::AioductError;
use crate::observer::LocalConnectionObservationOwner;
use crate::pool::{PooledConnection, ProtocolHint};
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::HttpEngineLocal;
use super::h2_peer_settings::{H2PeerSettingsRequirement, observe_h2_frames};

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: crate::observer::Observer + 'static,
{
    pub(crate) fn begin_connection_observation(&self) -> Option<LocalConnectionObservationOwner>
    where
        O: crate::observer::Observer,
    {
        LocalConnectionObservationOwner::local(&*self.observer)
    }

    #[cfg(all(test, feature = "compio"))]
    pub(crate) fn connect_plaintext_local_with_hint<S>(
        &self,
        stream: S,
        force_h2c: bool,
    ) -> Pin<Box<dyn Future<Output = Result<PooledConnection<RequestBodyLocal>, AioductError>> + '_>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_plaintext_local_with_hint_observed(
            stream,
            force_h2c,
            self.begin_connection_observation(),
            Default::default(),
        )
    }

    #[cfg(all(test, feature = "compio"))]
    pub(crate) fn connect_plaintext_local_with_hint_observed<S>(
        &self,
        stream: S,
        force_h2c: bool,
        observation: Option<LocalConnectionObservationOwner>,
        group: crate::runtime::task_group::TaskGroup,
    ) -> Pin<Box<dyn Future<Output = Result<PooledConnection<RequestBodyLocal>, AioductError>> + '_>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        if force_h2c {
            Box::pin(self.connect_h2_prior_knowledge_local_with_observation(
                stream,
                observation,
                group,
            ))
        } else {
            Box::pin(self.connect_h1_local_with_observation(stream, observation, group))
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn connect_h1_local<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_h1_local_with_observation(
            stream,
            self.begin_connection_observation(),
            Default::default(),
        )
        .await
    }

    pub(crate) async fn connect_h1_local_with_observation<S>(
        &self,
        stream: S,
        observation: Option<LocalConnectionObservationOwner>,
        group: crate::runtime::task_group::TaskGroup,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        let transport = observation
            .as_ref()
            .and_then(crate::observer::transport::LocalTransportObservation::new);
        if let Some(transport) = transport {
            let stream = crate::observer::transport::ObservedIo::new(stream, transport.clone());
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
        transport: Option<crate::observer::transport::LocalTransportObservation>,
        group: crate::runtime::task_group::TaskGroup,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let (sender, conn) = match hyper::client::conn::http1::handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                group.close();
                group.drained().await;
                let error = crate::error::AioductError::from(error);
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };

        let handoff = crate::upgrade::LocalH1Handoff::default();
        let mut pooled = PooledConnection::new_h1(sender);
        pooled.local_h1_handoff = Some(handoff.clone());
        if let Some(observation) = observation {
            let connection = crate::observer::ConnectionAssociation::allocate();
            pooled
                .metrics
                .set_local_observation(connection, observation);
            pooled.observe_established();
        }
        if let Some(transport) = &transport {
            transport.established();
        }

        let driver = group.track(async move {
            match conn.without_shutdown().await {
                Ok(parts) => {
                    if let Some(transport) = &transport {
                        transport.driver_ended(None);
                    }
                    handoff.deliver(parts).await;
                }
                Err(error) => {
                    if let Some(transport) = transport {
                        transport.driver_ended(Some(crate::error::AioductError::from(error)));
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

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn connect_h2_prior_knowledge_local<S>(
        &self,
        stream: S,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_h2_prior_knowledge_local_with_observation(
            stream,
            self.begin_connection_observation(),
            Default::default(),
        )
        .await
    }

    pub(crate) async fn connect_h2_prior_knowledge_local_with_observation<S>(
        &self,
        stream: S,
        observation: Option<LocalConnectionObservationOwner>,
        group: crate::runtime::task_group::TaskGroup,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.handshake_h2_local(
            stream,
            observation,
            H2PeerSettingsRequirement::NotRequired,
            group,
        )
        .await
    }

    pub(super) async fn handshake_h2_local<S>(
        &self,
        stream: S,
        observation: Option<LocalConnectionObservationOwner>,
        settings: H2PeerSettingsRequirement,
        group: crate::runtime::task_group::TaskGroup,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        let close_guard = group.close_on_drop();
        let mut builder = hyper::client::conn::http2::Builder::new(
            group.executor(crate::runtime::executor::completion_executor::<R>()),
        );
        if let Some(ref h2) = self.core.http2 {
            h2.apply(&mut builder);
        }
        let exit = group.register_h2_driver();
        let (stream, confirmation) =
            observe_h2_frames(stream, self.core.http2.as_ref(), settings, exit.state());
        let (sender, mut conn) = match builder.handshake(stream).await {
            Ok(value) => value,
            Err(error) => {
                group.close();
                group.drained().await;
                let error = crate::error::AioductError::from(error);
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };
        if let Some(confirmation) = confirmation {
            // Poll the driver locally until the policy-required SETTINGS preface
            // arrives. No association or lifecycle is published before acceptance.
            let result = confirmation.accept_with_driver::<R, _>(&mut conn).await;
            if let Err(error) = result {
                drop(conn);
                group.close();
                group.drained().await;
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        }

        let mut pooled = PooledConnection::new_h2(sender);
        if let Some(observation) = observation {
            let connection = crate::observer::ConnectionAssociation::allocate();
            pooled
                .metrics
                .set_local_observation(connection, observation);
            pooled.observe_established();
        }
        let metrics = std::sync::Arc::clone(&pooled.metrics);
        let driver = group.track(async move {
            let error = (&mut conn)
                .await
                .err()
                .map(crate::error::AioductError::from);
            super::connection_lifecycle::observe_h2_closed(exit, &metrics, error);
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
        group: crate::runtime::task_group::TaskGroup,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.handshake_h2_local(
            stream,
            observation,
            H2PeerSettingsRequirement::Required,
            group,
        )
        .await
    }

    #[cfg(all(feature = "rustls", feature = "compio"))]
    #[cfg(test)]
    pub(crate) async fn connect_tls_local<S>(
        &self,
        tcp_stream: S,
        host: &str,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_tls_local_with_hint(tcp_stream, host, ProtocolHint::Auto)
            .await
    }

    #[cfg(all(feature = "rustls", feature = "compio"))]
    #[allow(dead_code)]
    pub(crate) async fn connect_tls_local_with_hint<S>(
        &self,
        tcp_stream: S,
        host: &str,
        protocol_hint: ProtocolHint,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_tls_local_with_hint_observed(tcp_stream, host, protocol_hint, |_, _| {})
            .await
    }

    #[cfg(all(feature = "rustls", feature = "compio"))]
    pub(crate) async fn connect_tls_local_with_hint_observed<S, F>(
        &self,
        tcp_stream: S,
        host: &str,
        protocol_hint: ProtocolHint,
        on_tls_complete: F,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
        F: FnOnce(&crate::tls::TlsStream<S>, std::time::Duration),
    {
        self.connect_tls_local_with_hint_observed_with_owner(
            tcp_stream,
            host,
            protocol_hint,
            self.begin_connection_observation(),
            Default::default(),
            on_tls_complete,
        )
        .await
    }

    #[cfg(all(feature = "rustls", feature = "compio"))]
    pub(crate) async fn connect_tls_local_with_hint_observed_with_owner<S, F>(
        &self,
        tcp_stream: S,
        host: &str,
        protocol_hint: ProtocolHint,
        observation: Option<LocalConnectionObservationOwner>,
        group: crate::runtime::task_group::TaskGroup,
        on_tls_complete: F,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
        F: FnOnce(&crate::tls::TlsStream<S>, std::time::Duration),
    {
        if let Some(observation) = observation.as_ref()
            && observation
                .interest()
                .contains(crate::observer::Interest::CONNECTION_ESTABLISHMENT)
        {
            observation.emit(&crate::observer::ConnectionObservationEvent::PhaseStarted {
                phase: crate::observer::ConnectionEstablishmentPhase::TlsHandshake,
                at: crate::observer::Instant::now(),
            });
        }

        use crate::tls::TlsConnectLocal;
        use std::time::Instant;

        let tls_start = Instant::now();

        let mut tls_connector = self
            .core
            .tls
            .as_deref()
            .ok_or_else(|| {
                let error = AioductError::Tls("no TLS connector configured".into());
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                error
            })?
            .clone();
        match protocol_hint {
            ProtocolHint::Http1 => {
                tls_connector.config_mut().alpn_protocols = vec![b"http/1.1".to_vec()];
            }
            ProtocolHint::Http2 | ProtocolHint::H2c => {
                tls_connector.config_mut().alpn_protocols = vec![b"h2".to_vec()];
            }
            ProtocolHint::Auto | ProtocolHint::Http3 | ProtocolHint::AdaptiveH2c => {}
        }

        let tls_stream = <crate::tls::RustlsConnector as TlsConnectLocal<S>>::connect_local(
            &tls_connector,
            host,
            tcp_stream,
        )
        .await
        .map_err(|e| {
            let error = AioductError::Tls(Box::new(e));
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            error
        })?;

        let tls_duration = tls_start.elapsed();
        on_tls_complete(&tls_stream, tls_duration);

        let alpn =
            crate::tls::RustlsConnector::negotiated_http_protocol(tls_stream.tls_connection())
                .map_err(|protocol| {
                    let error = AioductError::Unsupported(format!(
                        "upstream negotiated unsupported ALPN protocol `{}`",
                        String::from_utf8_lossy(protocol)
                    ));
                    if let Some(observation) = observation.as_ref() {
                        observation.establishment_failed(&error);
                    }
                    error
                })?;
        let tls_info = std::sync::Arc::new(tls_stream.tls_info());

        if matches!(protocol_hint, ProtocolHint::Http2 | ProtocolHint::H2c)
            && alpn != Some(crate::tls::AlpnProtocol::H2)
        {
            let error = AioductError::Unsupported(
                "upstream did not negotiate required HTTP/2 ALPN".to_owned(),
            );
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            return Err(error);
        }

        if let Some(observation) = observation.as_ref()
            && observation
                .interest()
                .contains(crate::observer::Interest::CONNECTION_ESTABLISHMENT)
        {
            observation.emit(
                &crate::observer::ConnectionObservationEvent::PhaseCompleted {
                    phase: crate::observer::ConnectionEstablishmentPhase::TlsHandshake,
                    at: crate::observer::Instant::now(),
                },
            );
        }

        match alpn {
            Some(crate::tls::AlpnProtocol::H2) => {
                let mut pooled = self
                    .handshake_h2_local(
                        tls_stream,
                        observation,
                        H2PeerSettingsRequirement::NotRequired,
                        group,
                    )
                    .await?;
                pooled.tls_info = Some(tls_info);
                pooled.tls_handshake_duration = Some(tls_duration);
                Ok(pooled)
            }
            _ => {
                let mut pooled = self
                    .connect_h1_local_with_observation(tls_stream, observation, group)
                    .await?;
                pooled.tls_info = Some(tls_info);
                pooled.tls_handshake_duration = Some(tls_duration);
                Ok(pooled)
            }
        }
    }

    #[cfg(all(feature = "rustls", not(feature = "compio")))]
    #[allow(dead_code)]
    pub(crate) async fn connect_tls_local_with_hint<S>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_tls_local_with_hint_observed_with_owner(
            _tcp_stream,
            _host,
            _protocol_hint,
            self.begin_connection_observation(),
            Default::default(),
            |_, _| {},
        )
        .await
    }

    #[cfg(all(feature = "rustls", not(feature = "compio")))]
    pub(crate) async fn connect_tls_local_with_hint_observed_with_owner<S, F>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
        observation: Option<LocalConnectionObservationOwner>,
        _group: crate::runtime::task_group::TaskGroup,
        _on_tls_complete: F,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
        F: FnOnce(&(), std::time::Duration),
    {
        let error = AioductError::Tls("TLS with !Send streams requires the compio feature".into());
        if let Some(observation) = observation.as_ref() {
            observation.establishment_failed(&error);
        }
        Err(error)
    }

    #[cfg(not(feature = "rustls"))]
    #[allow(dead_code)]
    pub(crate) async fn connect_tls_local_with_hint<S>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        self.connect_tls_local_with_hint_observed_with_owner(
            _tcp_stream,
            _host,
            _protocol_hint,
            self.begin_connection_observation(),
            Default::default(),
            |_, _| {},
        )
        .await
    }

    #[cfg(not(feature = "rustls"))]
    pub(crate) async fn connect_tls_local_with_hint_observed_with_owner<S, F>(
        &self,
        _tcp_stream: S,
        _host: &str,
        _protocol_hint: ProtocolHint,
        observation: Option<LocalConnectionObservationOwner>,
        _group: crate::runtime::task_group::TaskGroup,
        _on_tls_complete: F,
    ) -> Result<PooledConnection<RequestBodyLocal>, AioductError>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
        F: FnOnce(&(), std::time::Duration),
    {
        let error = AioductError::Tls("HTTPS requires the `rustls` TLS backend feature".into());
        if let Some(observation) = observation.as_ref() {
            observation.establishment_failed(&error);
        }
        Err(error)
    }
}
