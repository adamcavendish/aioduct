//! Local HTTP/3 task ownership. This is not a QUIC retirement receipt.
//!
//! The group acknowledges destruction of the H3 driver and upload futures;
//! separate registries revoke request/response owners. Quinn's protocol core,
//! routing entries and I/O still have independent disposal obligations.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};

use quinn::ConnectionError as QuinnConnectionError;

use super::driver::{Driver, DriverExit};
use super::endpoint::Connection;
use super::handshake::driver_can_explain;
use crate::pool::connection::ConnectionMetrics;
use crate::runtime::task_group::TaskGroup;

/// Shared state for the driver, pooled senders and exchanges on one H3 connection.
pub(super) struct Lifecycle {
    pub(super) tasks: TaskGroup,
    pub(super) responses: super::response::ResponseOwners,
    pub(super) requests: super::ownership::RequestOwners,
    // This receipt retains no transport owners. Keep it separate from the H3
    // trigger: QUIC can encounter a later I/O failure while closing.
    pub(super) quinn: Driver,
    cause: Mutex<Option<h3::error::ConnectionError>>,
}

impl Lifecycle {
    pub(super) fn new(quinn: Driver, tasks: TaskGroup) -> Self {
        Self {
            tasks,
            responses: super::response::ResponseOwners::default(),
            requests: super::ownership::RequestOwners::default(),
            quinn,
            cause: Mutex::default(),
        }
    }

    pub(super) fn cause(&self) -> Option<h3::error::ConnectionError> {
        self.cause
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn terminate(
        &self,
        cause: h3::error::ConnectionError,
        connection: &quinn::Connection,
    ) -> h3::error::ConnectionError {
        let cause = prefer_quinn_cause(cause, &self.quinn);
        // The exclusive endpoint can close QUIC before the H3 driver receives
        // group cancellation. Both orders represent the same pool retirement.
        let cause = match &cause {
            h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(e))
                if matches!(e.downcast_ref(), Some(QuinnConnectionError::LocallyClosed))
                    && self.tasks.retired_by_pool() =>
            {
                pool_retired()
            }
            _ => cause,
        };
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
        if connection.close_reason().is_none() {
            //= references/rfc/rfc9114.txt#section-5.2
            //# An endpoint that completes a
            //# graceful shutdown SHOULD use the H3_NO_ERROR error code when closing
            //# the connection.
            let code = if super::request::is_h3_no_error_equivalent(&cause) {
                0x100
            } else {
                0x102
            };
            connection.close(quinn::VarInt::from_u32(code), b"H3 driver ended");
        }
        self.quinn.remember_close(connection);
        // The transport is terminal before collecting ready response data, so
        // the snapshot cannot consume an unbounded stream of new network input.
        self.responses.close(cause.clone());
        self.requests.close(cause.clone());
        cause
    }

    pub(super) fn driver(
        self: &Arc<Self>,
        metrics: Arc<ConnectionMetrics>,
        connection: Connection,
    ) -> DriverOutcome {
        DriverOutcome {
            lifecycle: self.clone(),
            metrics: Some(metrics),
            connection,
        }
    }
}

/// Constructed before spawn so dropping an unpolled driver is observable too.
pub(super) struct DriverOutcome {
    lifecycle: Arc<Lifecycle>,
    metrics: Option<Arc<ConnectionMetrics>>,
    connection: Connection,
}

impl DriverOutcome {
    pub(super) fn finish(mut self, cause: h3::error::ConnectionError) {
        let cause = self.lifecycle.terminate(cause, &self.connection);
        if let Some(metrics) = self.metrics.take() {
            let error = (!super::request::is_h3_no_error_equivalent(&cause))
                .then(|| connection_error(cause));
            metrics.observe_closed(error);
        }
    }
}

impl Drop for DriverOutcome {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            let cause = failed_driver_cause(&self.lifecycle.quinn).unwrap_or_else(|| {
                if self.lifecycle.tasks.retired_by_pool() {
                    match self.connection.close_reason() {
                        None | Some(QuinnConnectionError::LocallyClosed) => pool_retired(),
                        Some(error) => transport_cause(error),
                    }
                } else {
                    driver_lost()
                }
            });
            let cause = self.lifecycle.terminate(cause, &self.connection);
            metrics.observe_closed(
                (!super::request::is_h3_no_error_equivalent(&cause))
                    .then(|| connection_error(cause)),
            );
        }
    }
}

// Upstream h3's Error implementation has no source(). Keep its protocol value
// for Display/classification while exposing the original typed transport cause.
#[derive(Debug)]
pub(super) struct ConnectionFailure(pub(super) h3::error::ConnectionError);

impl std::fmt::Display for ConnectionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ConnectionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(connection_error_source(&self.0))
    }
}

pub(super) fn connection_error(cause: h3::error::ConnectionError) -> crate::AioductError {
    crate::AioductError::Other(Box::new(ConnectionFailure(cause)))
}

pub(super) fn connection_error_source(
    cause: &h3::error::ConnectionError,
) -> &(dyn std::error::Error + 'static) {
    match cause {
        h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(
            source,
        )) => &**source,
        cause => cause,
    }
}

/// Watch the transport driver even when ordinary QUIC operations never wake.
/// This observes termination only, not driver/core/route disposal.
pub(super) async fn until_quinn_ends<F: Future>(
    driver: &Driver,
    future: F,
) -> Result<F::Output, Arc<DriverExit>> {
    use futures_util::future::{Either, select};
    match select(pin!(driver.terminated()), pin!(future)).await {
        Either::Left((exit, pending)) if matches!(*exit, DriverExit::Finished(None)) => {
            // A handshake can fail before a public Connection was available.
            // Quinn's Connecting then carries the actual protocol close reason.
            Ok(pending.await)
        }
        Either::Left((exit, _)) => Err(exit),
        Either::Right((value, _)) => Ok(value),
    }
}

/// The driver can wake before H3 polls a transport close already recorded
/// by Quinn. A concurrent socket failure must not mask a fatal close.
pub(super) fn setup_driver_cause(
    outcome: Arc<DriverExit>,
    reason: Option<QuinnConnectionError>,
) -> h3::error::ConnectionError {
    if let Some(reason) = reason
        && !driver_can_explain(&reason, &outcome)
    {
        return transport_cause(reason);
    }
    quinn_cause(outcome)
}

pub(super) fn quinn_cause(outcome: Arc<DriverExit>) -> h3::error::ConnectionError {
    match &*outcome {
        DriverExit::Finished(Some(error)) => transport_cause(error.clone()),
        _ => h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(
            outcome,
        )),
    }
}

pub(super) fn transport_cause(error: QuinnConnectionError) -> h3::error::ConnectionError {
    match super::quinn_adapter::convert_connection_error(error) {
        h3::quic::ConnectionErrorIncoming::Timeout => h3::error::ConnectionError::Timeout,
        cause => h3::error::ConnectionError::Remote(cause),
    }
}

fn pool_retired() -> h3::error::ConnectionError {
    h3::error::ConnectionError::Local {
        error: h3::error::internal_error::InternalConnectionError::new(
            h3::error::Code::H3_NO_ERROR,
            "connection retired by the pool".into(),
        )
        .into(),
    }
}

pub(super) fn failed_driver_cause(driver: &Driver) -> Option<h3::error::ConnectionError> {
    let outcome = driver.outcome()?;
    if matches!(&*outcome, DriverExit::Finished(_)) {
        return None;
    }
    Some(quinn_cause(outcome))
}

pub(super) fn prefer_quinn_cause(
    cause: h3::error::ConnectionError,
    driver: &Driver,
) -> h3::error::ConnectionError {
    // Replace a Quinn close notification, not a distinct HTTP/3 protocol error,
    // timeout or peer application close that preceded a later driver failure.
    if let h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(source)) =
        &cause
        && let Some(reason) = source.downcast_ref::<QuinnConnectionError>()
        && let Some(exit) = driver.outcome()
        && !matches!(*exit, DriverExit::Finished(_))
        && driver_can_explain(reason, &exit)
    {
        return quinn_cause(exit);
    }
    cause
}

pub(super) fn driver_lost() -> h3::error::ConnectionError {
    h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(Arc::new(
        std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "HTTP/3 driver stopped before reporting a connection outcome",
        ),
    )))
}

/// Cancelled or failed H3 setup must explicitly close its QUIC connection,
/// including when another diagnostic/endpoint owner retains a connection clone.
pub(super) struct HandshakeGuard {
    pub(super) connection: Connection,
    armed: bool,
}

impl HandshakeGuard {
    pub(super) fn new(connection: Connection) -> Self {
        Self {
            connection,
            armed: true,
        }
    }

    pub(super) fn adapter<R: crate::runtime::RuntimePoll>(
        &self,
    ) -> super::quinn_adapter::Connection {
        super::quinn_adapter::Connection::new(&self.connection, R::now)
    }

    pub(super) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        if self.armed && self.connection.close_reason().is_none() {
            self.connection.close(
                quinn::VarInt::from_u32(0x100), // H3_NO_ERROR
                b"H3 setup abandoned",
            );
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
