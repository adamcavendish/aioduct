//! Local HTTP/3 task ownership. This is not a QUIC retirement receipt.
//!
//! The group acknowledges destruction of the H3 driver and upload futures;
//! separate registries revoke request/response owners. QUIC's protocol core,
//! routing entries and I/O still have independent disposal obligations.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};

#[cfg(all(feature = "http3", feature = "rustls"))]
use quinn_proto::ConnectionError as QuinnConnectionError;

use super::error::{from_driver_termination, from_quic_connection_error};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
use super::handshake::driver_can_explain;
#[cfg(not(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
)))]
use super::handshake::driver_can_explain_mapped as driver_can_explain;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::pool::connection::ConnectionMetrics;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::quic::QuicConnection;
use crate::quic::driver_state::{Driver, DriverReason, DriverTermination};
use crate::runtime::task_group::TaskGroup;
use crate::{HttpProtocolError, PeerOrigin, QuicCloseKind, QuicDriverErrorKind};

/// Shared state for the driver, pooled senders and exchanges on one H3 connection.
pub(super) struct Lifecycle {
    pub(super) tasks: TaskGroup,
    pub(super) responses: super::response::ResponseOwners,
    pub(super) requests: super::ownership::RequestOwners,
    // This receipt retains no transport owners. Keep it separate from the H3
    // trigger: QUIC can encounter a later I/O failure while closing.
    pub(super) driver: Driver,
    cause: Mutex<Option<HttpProtocolError>>,
}

impl Lifecycle {
    pub(super) fn new(driver: Driver, tasks: TaskGroup) -> Self {
        Self {
            tasks,
            responses: super::response::ResponseOwners::default(),
            requests: super::ownership::RequestOwners::default(),
            driver,
            cause: Mutex::default(),
        }
    }

    pub(super) fn cause(&self) -> Option<HttpProtocolError> {
        self.cause
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn terminate(
        &self,
        cause: HttpProtocolError,
        connection: &QuicConnection,
    ) -> HttpProtocolError {
        self.terminate_with(
            cause,
            || connection.close_reason(),
            |code| {
                connection.close(quinn_proto::VarInt::from_u32(code), b"H3 driver ended");
            },
        )
    }

    pub(super) fn terminate_with(
        &self,
        cause: HttpProtocolError,
        close_reason: impl Fn() -> Option<DriverReason>,
        close: impl FnOnce(u32),
    ) -> HttpProtocolError {
        let cause = normalize_close_cause(cause, &self.driver, self.tasks.retired_by_pool());
        let cause = {
            let mut current = self.cause.lock().unwrap_or_else(|error| error.into_inner());
            // A later cancellation or destructor must not replace the actual
            // protocol error that initiated cleanup.
            current.get_or_insert(cause).clone()
        };
        // Stop admission before potentially lengthy response snapshots. The
        // tasks remain registered until their actual destruction, and a panic
        // during a snapshot cannot leave siblings running.
        self.tasks.close();
        if close_reason().is_none() {
            //= references/rfc/rfc9114.txt#section-5.2
            //# An endpoint that completes a
            //# graceful shutdown SHOULD use the H3_NO_ERROR error code when closing
            //# the connection.
            close(h3_close_code(&cause));
        }
        self.driver.remember_close_reason(close_reason());
        // The transport is terminal before collecting ready response data, so
        // the snapshot cannot consume an unbounded stream of new network input.
        self.responses.close(cause.clone());
        self.requests.close(cause.clone());
        cause
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn driver(
        self: &Arc<Self>,
        metrics: Arc<ConnectionMetrics>,
        connection: QuicConnection,
    ) -> DriverOutcome {
        DriverOutcome {
            lifecycle: self.clone(),
            metrics: Some(metrics),
            connection,
        }
    }
}

pub(super) fn normalize_close_cause(
    cause: HttpProtocolError,
    driver: &Driver,
    retired_by_pool: bool,
) -> HttpProtocolError {
    let cause = prefer_driver_cause(cause, driver);
    // The exclusive endpoint can close QUIC before the H3 driver receives
    // group cancellation. Both orders represent the same pool retirement.
    match &cause {
        HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed,
            ..
        } if retired_by_pool => pool_retired(),
        _ => cause,
    }
}

pub(super) fn h3_close_code(cause: &HttpProtocolError) -> u32 {
    if cause.is_h3_no_error_equivalent() {
        0x100
    } else {
        0x102
    }
}

/// Constructed before spawn so dropping an unpolled driver is observable too.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct DriverOutcome {
    lifecycle: Arc<Lifecycle>,
    metrics: Option<Arc<ConnectionMetrics>>,
    connection: QuicConnection,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl DriverOutcome {
    /// Return any QUIC close reason already decoded on the underlying connection.
    pub(super) fn connection_close_reason(&self) -> Option<DriverReason> {
        self.connection.close_reason()
    }

    /// Compute the fallback termination cause when the driver task is
    /// cancelled or dropped without `poll_drive` returning `Poll::Ready`.
    pub(super) fn cancel_cause(&self) -> HttpProtocolError {
        if let Some(outcome) = self.lifecycle.driver.outcome() {
            if !matches!(&*outcome, DriverTermination::Finished(_)) {
                return established_driver_cause(outcome, self.connection.close_reason());
            }
            if let DriverTermination::Finished(Some(reason)) = &*outcome
                && !matches!(reason, QuinnConnectionError::LocallyClosed)
            {
                return transport_cause(reason.clone());
            }
        }
        match self.connection.close_reason() {
            Some(reason) if !matches!(reason, QuinnConnectionError::LocallyClosed) => {
                transport_cause(reason)
            }
            _ if self.lifecycle.tasks.retired_by_pool() => pool_retired(),
            _ => driver_lost(),
        }
    }

    pub(super) fn finish(mut self, cause: HttpProtocolError) {
        let cause = self.lifecycle.terminate(cause, &self.connection);
        if let Some(metrics) = self.metrics.take() {
            let error = (!cause.is_h3_no_error_equivalent()).then(|| connection_error(cause));
            metrics.observe_closed(error);
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for DriverOutcome {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            let cause = self.cancel_cause();
            let cause = self.lifecycle.terminate(cause, &self.connection);
            metrics.observe_closed(
                (!cause.is_h3_no_error_equivalent()).then(|| connection_error(cause)),
            );
        }
    }
}

pub(super) fn connection_error(cause: HttpProtocolError) -> crate::AioductError {
    crate::AioductError::HttpProtocol(cause)
}

/// Watch the transport driver even when ordinary QUIC operations never wake.
/// This observes termination only, not driver/core/route disposal.
pub(super) async fn until_driver_ends<F: Future>(
    driver: &Driver,
    future: F,
) -> Result<F::Output, Arc<DriverTermination>> {
    use futures_util::future::{Either, select};
    match select(pin!(driver.terminated()), pin!(future)).await {
        Either::Left((exit, pending)) if matches!(*exit, DriverTermination::Finished(None)) => {
            // A handshake can fail before a public Connection was available.
            // `QuicConnecting` then carries the actual protocol close reason.
            Ok(pending.await)
        }
        Either::Left((exit, _)) => Err(exit),
        Either::Right((value, _)) => Ok(value),
    }
}

/// The driver can wake before H3 polls a transport close already recorded
/// by QUIC. A concurrent socket failure must not mask a fatal close.
pub(super) fn setup_driver_cause(
    outcome: Arc<DriverTermination>,
    reason: Option<DriverReason>,
) -> HttpProtocolError {
    if let Some(reason) = reason
        && !driver_can_explain(&reason)
    {
        return transport_cause(reason);
    }
    driver_cause(outcome)
}

/// Resolve an established H3 connection's driver termination against any QUIC
/// close reason already decoded on the connection.
///
/// A peer application close (such as `H3_VERSION_FALLBACK`), fatal transport
/// error, or idle timeout decoded before a concurrent `EndpointLost`/`Io`/
/// `Stopped` termination must be preserved rather than overwritten by the
/// driver failure.
pub(super) fn established_driver_cause(
    outcome: Arc<DriverTermination>,
    reason: Option<DriverReason>,
) -> HttpProtocolError {
    if let Some(reason) = reason {
        let cause = transport_cause(reason);
        if !driver_can_explain_close_cause(&cause) {
            return cause;
        }
    }
    driver_cause(outcome)
}

pub(super) fn driver_cause(outcome: Arc<DriverTermination>) -> HttpProtocolError {
    from_driver_termination(&outcome)
}

pub(super) fn transport_cause(error: DriverReason) -> HttpProtocolError {
    from_quic_connection_error(error)
}

pub(super) fn pool_retired() -> HttpProtocolError {
    HttpProtocolError::Http3Connection {
        origin: PeerOrigin::Local,
        code: Some(HttpProtocolError::H3_NO_ERROR),
        message: "connection retired by the pool".to_owned(),
    }
}

fn driver_can_explain_close_cause(cause: &HttpProtocolError) -> bool {
    // Only local close, peer reset, or transport refusal can be superseded by
    // a concurrent driver failure; never replace an HTTP/3 protocol error,
    // idle timeout, or peer application close.
    matches!(
        cause,
        HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed | QuicCloseKind::Reset,
            ..
        } | HttpProtocolError::QuicTransport {
            error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
            ..
        }
    )
}

pub(super) fn prefer_driver_cause(cause: HttpProtocolError, driver: &Driver) -> HttpProtocolError {
    // Replace a QUIC close notification, not a distinct HTTP/3 protocol error,
    // timeout or peer application close that preceded a later driver failure.
    if let Some(exit) = driver.outcome()
        && !matches!(*exit, DriverTermination::Finished(_))
        && driver_can_explain_close_cause(&cause)
    {
        return driver_cause(exit);
    }
    cause
}

pub(super) fn driver_lost() -> HttpProtocolError {
    HttpProtocolError::QuicDriver {
        kind: QuicDriverErrorKind::Stopped,
        endpoint_lost: false,
        message: "HTTP/3 driver stopped before reporting a connection outcome".to_owned(),
    }
}

/// Cancelled or failed H3 setup must explicitly close its QUIC connection,
/// including when another diagnostic/endpoint owner retains a connection clone.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct HandshakeGuard {
    pub(super) connection: QuicConnection,
    armed: bool,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl HandshakeGuard {
    pub(super) fn new(connection: QuicConnection) -> Self {
        Self {
            connection,
            armed: true,
        }
    }

    pub(super) fn disarm(mut self) {
        self.armed = false;
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        if self.armed && self.connection.close_reason().is_none() {
            self.connection.close(
                quinn_proto::VarInt::from_u32(0x100), // H3_NO_ERROR
                b"H3 setup abandoned",
            );
        }
    }
}

#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
mod tests;
