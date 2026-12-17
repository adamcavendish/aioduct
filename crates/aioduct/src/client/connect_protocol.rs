//! Sans-IO protocol selection, TLS/ALPN policy, and handshake helpers shared
//! by the `SendMode` and `LocalMode` protocol-connect drivers in `driver`.

mod driver;

#[cfg(feature = "rustls")]
use std::sync::Arc;
#[cfg(feature = "rustls")]
use std::time::Duration;

use hyper::client::conn::http2;
#[cfg(feature = "rustls")]
use rustls::pki_types::CertificateDer;

use crate::error::AioductError;
use crate::http2::Http2Config;
use crate::observer::{
    ConnectionAssociation, ConnectionObservationOwner, LocalConnectionObservationOwner,
};
#[cfg(feature = "rustls")]
use crate::observer::{ConnectionEstablishmentPhase, EstablishmentReceiver};
use crate::pool::PooledConnection;
#[cfg(any(feature = "rustls", test))]
use crate::pool::ProtocolHint;
use crate::runtime::task_group::TaskGroup;
#[cfg(feature = "rustls")]
use crate::tls::{AlpnProtocol, RustlsConnector, TlsInfo, TlsStream};

/// Uniform observation hooks for `SendMode` and `LocalMode` connection owners.
trait ProtocolObservation {
    #[cfg(feature = "rustls")]
    fn emit_tls_phase_started(&self);
    #[cfg(feature = "rustls")]
    fn emit_tls_phase_completed(&self);
    fn establishment_failed(&self, error: &AioductError);
}

impl ProtocolObservation for ConnectionObservationOwner {
    #[cfg(feature = "rustls")]
    fn emit_tls_phase_started(&self) {
        EstablishmentReceiver::emit_establishment_phase_started(
            self,
            ConnectionEstablishmentPhase::TlsHandshake,
        );
    }

    #[cfg(feature = "rustls")]
    fn emit_tls_phase_completed(&self) {
        EstablishmentReceiver::emit_establishment_phase_completed(
            self,
            ConnectionEstablishmentPhase::TlsHandshake,
        );
    }

    fn establishment_failed(&self, error: &AioductError) {
        Self::establishment_failed(self, error);
    }
}

impl ProtocolObservation for LocalConnectionObservationOwner {
    #[cfg(feature = "rustls")]
    fn emit_tls_phase_started(&self) {
        EstablishmentReceiver::emit_establishment_phase_started(
            self,
            ConnectionEstablishmentPhase::TlsHandshake,
        );
    }

    #[cfg(feature = "rustls")]
    fn emit_tls_phase_completed(&self) {
        EstablishmentReceiver::emit_establishment_phase_completed(
            self,
            ConnectionEstablishmentPhase::TlsHandshake,
        );
    }

    fn establishment_failed(&self, error: &AioductError) {
        Self::establishment_failed(self, error);
    }
}

fn fail_establishment<O: ProtocolObservation>(
    observation: Option<&O>,
    error: AioductError,
) -> AioductError {
    if let Some(observation) = observation {
        observation.establishment_failed(&error);
    }
    error
}

async fn fail_group_establishment<O: ProtocolObservation>(
    group: &TaskGroup,
    observation: Option<&O>,
    error: AioductError,
) -> AioductError {
    group.close();
    group.drained().await;
    fail_establishment(observation, error)
}

fn configure_h2_builder<E: Clone>(executor: E, http2: Option<&Http2Config>) -> http2::Builder<E> {
    let mut builder = http2::Builder::new(executor);
    if let Some(h2) = http2 {
        h2.apply(&mut builder);
    }
    builder
}

fn attach_local_observation<B>(
    pooled: &mut PooledConnection<B>,
    observation: Option<LocalConnectionObservationOwner>,
) {
    if let Some(observation) = observation {
        let connection = ConnectionAssociation::allocate();
        pooled
            .metrics
            .set_local_observation(connection, observation);
        pooled.observe_established();
    }
}

/// Returns the explicit ALPN protocol override required by `protocol_hint`, or
/// `None` when the connector's default ALPN list should be kept.
#[cfg(any(feature = "rustls", test))]
fn alpn_protocols_for_hint(protocol_hint: ProtocolHint) -> Option<Vec<Vec<u8>>> {
    match protocol_hint {
        ProtocolHint::AutoHttp1 | ProtocolHint::Http1 => Some(vec![b"http/1.1".to_vec()]),
        ProtocolHint::Http2 | ProtocolHint::H2c => Some(vec![b"h2".to_vec()]),
        ProtocolHint::Auto | ProtocolHint::Http3 | ProtocolHint::AdaptiveH2c => None,
    }
}

#[cfg(feature = "rustls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NegotiatedTlsProtocol {
    Http1,
    Http2,
}

#[cfg(feature = "rustls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerChainCapture {
    Skip,
    ForHttp2,
}

#[cfg(feature = "rustls")]
struct CompletedTlsHandshake {
    protocol: NegotiatedTlsProtocol,
    tls_info: Arc<TlsInfo>,
    tls_duration: Duration,
    peer_chain: Option<Arc<[CertificateDer<'static>]>>,
}

#[cfg(feature = "rustls")]
fn prepare_tls_connector<O: ProtocolObservation>(
    tls: Option<&RustlsConnector>,
    protocol_hint: ProtocolHint,
    observation: Option<&O>,
) -> Result<RustlsConnector, AioductError> {
    let mut connector = tls
        .ok_or_else(|| {
            fail_establishment(
                observation,
                AioductError::Tls("no TLS connector configured".into()),
            )
        })?
        .clone();
    if let Some(alpn_protocols) = alpn_protocols_for_hint(protocol_hint) {
        connector.config_mut().alpn_protocols = alpn_protocols;
    }
    Ok(connector)
}

#[cfg(feature = "rustls")]
fn unsupported_alpn_error(protocol: &[u8]) -> AioductError {
    AioductError::Unsupported(format!(
        "upstream negotiated unsupported ALPN protocol `{}`",
        String::from_utf8_lossy(protocol)
    ))
}

#[cfg(feature = "rustls")]
fn validate_negotiated_alpn(
    protocol_hint: ProtocolHint,
    alpn: Option<AlpnProtocol>,
) -> Result<NegotiatedTlsProtocol, AioductError> {
    if matches!(protocol_hint, ProtocolHint::Http2 | ProtocolHint::H2c)
        && alpn != Some(AlpnProtocol::H2)
    {
        return Err(AioductError::Unsupported(
            "upstream did not negotiate required HTTP/2 ALPN".to_owned(),
        ));
    }

    match alpn {
        Some(AlpnProtocol::H2) => Ok(NegotiatedTlsProtocol::Http2),
        Some(AlpnProtocol::H1) | None => Ok(NegotiatedTlsProtocol::Http1),
    }
}

#[cfg(feature = "rustls")]
fn peer_chain_capture_policy(
    connection_coalescing: bool,
    tls: Option<&RustlsConnector>,
) -> PeerChainCapture {
    if connection_coalescing && tls.is_some_and(RustlsConnector::can_verify_coalesced) {
        PeerChainCapture::ForHttp2
    } else {
        PeerChainCapture::Skip
    }
}

#[cfg(feature = "rustls")]
fn finish_tls_handshake<S, O: ProtocolObservation>(
    tls_stream: &TlsStream<S>,
    host: &str,
    protocol_hint: ProtocolHint,
    tls_duration: Duration,
    peer_chain_capture: PeerChainCapture,
    observation: Option<&O>,
) -> Result<CompletedTlsHandshake, AioductError> {
    #[cfg(not(feature = "tracing"))]
    let _ = host;

    let alpn = RustlsConnector::negotiated_http_protocol(tls_stream.tls_connection())
        .map_err(|protocol| fail_establishment(observation, unsupported_alpn_error(protocol)))?;

    #[cfg(feature = "tracing")]
    tracing::trace!(
        host = host,
        alpn = ?alpn,
        "tls.handshake.done",
    );

    let protocol = validate_negotiated_alpn(protocol_hint, alpn)
        .map_err(|error| fail_establishment(observation, error))?;

    if let Some(observation) = observation {
        observation.emit_tls_phase_completed();
    }

    let tls_info = Arc::new(tls_stream.tls_info());
    let peer_chain = if protocol == NegotiatedTlsProtocol::Http2
        && peer_chain_capture == PeerChainCapture::ForHttp2
    {
        tls_stream
            .tls_connection()
            .peer_certificates()
            .map(Arc::from)
    } else {
        None
    };

    Ok(CompletedTlsHandshake {
        protocol,
        tls_info,
        tls_duration,
        peer_chain,
    })
}

#[cfg(feature = "rustls")]
fn attach_tls_metadata<B>(pooled: &mut PooledConnection<B>, completed: CompletedTlsHandshake) {
    pooled.peer_chain = completed.peer_chain;
    pooled.tls_info = Some(completed.tls_info);
    pooled.tls_handshake_duration = Some(completed.tls_duration);
}

#[cfg(not(feature = "rustls"))]
fn fail_tls_feature_missing<O: ProtocolObservation>(observation: Option<&O>) -> AioductError {
    fail_establishment(
        observation,
        AioductError::Tls("HTTPS requires the `rustls` TLS backend feature".into()),
    )
}

#[cfg(test)]
mod tests;
