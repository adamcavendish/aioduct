//! Explicit lifecycle and disposal tracking for QUIC endpoint and connection
//! drivers.
//!
//! Aioduct's own endpoint and connection drivers record terminal protocol
//! reasons, fatal UDP I/O errors, cancellations, and disposal completion
//! directly on [`Driver`].

#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use event_listener::Event;

/// Owned, dependency-free projection of `quinn_proto::ConnectionError` shared
/// across boundary converters and the zero-TLS fuzz harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MappedConnectionClose {
    TimedOut,
    ApplicationClosed {
        code: u64,
        reason: Bytes,
    },
    TransportError {
        code: u64,
        frame_type: Option<String>,
        reason: String,
    },
    ConnectionClosed {
        code: u64,
        frame_type: Option<String>,
        reason: Bytes,
    },
    Reset,
    VersionMismatch,
    LocallyClosed,
    CidsExhausted,
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
impl From<quinn_proto::ConnectionError> for MappedConnectionClose {
    fn from(error: quinn_proto::ConnectionError) -> Self {
        match error {
            quinn_proto::ConnectionError::TimedOut => Self::TimedOut,
            quinn_proto::ConnectionError::ApplicationClosed(close) => Self::ApplicationClosed {
                code: close.error_code.into_inner(),
                reason: close.reason,
            },
            quinn_proto::ConnectionError::TransportError(err) => Self::TransportError {
                code: u64::from(err.code),
                frame_type: err.frame.map(|frame| frame.to_string()),
                reason: err.reason,
            },
            quinn_proto::ConnectionError::ConnectionClosed(close) => Self::ConnectionClosed {
                code: u64::from(close.error_code),
                frame_type: close.frame_type.map(|frame| frame.to_string()),
                reason: close.reason,
            },
            quinn_proto::ConnectionError::Reset => Self::Reset,
            quinn_proto::ConnectionError::VersionMismatch => Self::VersionMismatch,
            quinn_proto::ConnectionError::LocallyClosed => Self::LocallyClosed,
            quinn_proto::ConnectionError::CidsExhausted => Self::CidsExhausted,
        }
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
impl From<&quinn_proto::ConnectionError> for MappedConnectionClose {
    fn from(error: &quinn_proto::ConnectionError) -> Self {
        Self::from(error.clone())
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
pub(crate) type DriverReason = quinn_proto::ConnectionError;

#[cfg(not(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
)))]
pub(crate) type DriverReason = MappedConnectionClose;

/// Terminal outcome recorded when an endpoint or connection driver stops.
#[derive(Debug)]
pub(crate) enum DriverTermination {
    /// Driver exited normally, carrying the QUIC connection close reason if known.
    Finished(Option<DriverReason>),
    /// Driver terminated due to a fatal UDP I/O error.
    Io(io::Error),
    /// Connection driver lost its parent endpoint driver.
    EndpointLost(Arc<Self>),
    /// Driver future was dropped before reaching a normal or I/O exit.
    Stopped,
}

/// Shared termination and disposal receipt for one QUIC endpoint or connection
/// driver. Holds no socket or protocol handles of its own.
#[derive(Clone, Debug)]
pub(crate) struct Driver(Arc<DriverState>);

#[derive(Debug, Default)]
struct DriverState {
    endpoint: Option<Driver>,
    close_reason: OnceLock<DriverReason>,
    exit: OnceLock<Arc<DriverTermination>>,
    disposed: AtomicBool,
    handles_gone: AtomicBool,
    changed: Event,
    disposed_event: Event,
    handles_event: Event,
}

impl Driver {
    pub(crate) fn endpoint() -> Self {
        Self(Arc::default())
    }

    pub(crate) fn connection(&self) -> Self {
        Self(Arc::new(DriverState {
            endpoint: Some(self.clone()),
            ..DriverState::default()
        }))
    }

    /// Persist a close reason observed by upper layers before QUIC drains.
    pub(crate) fn remember_close_reason(&self, reason: Option<DriverReason>) {
        if let Some(reason) = reason {
            let _ = self.0.close_reason.set(reason);
        }
    }

    /// Return the first recorded terminal outcome, cascading non-normal
    /// endpoint failure into child connection drivers as `EndpointLost`.
    pub(crate) fn outcome(&self) -> Option<Arc<DriverTermination>> {
        if let Some(exit) = self.0.exit.get() {
            return Some(exit.clone());
        }
        let endpoint = self.0.endpoint.as_ref()?.0.exit.get()?;
        if matches!(**endpoint, DriverTermination::Finished(_)) {
            return None;
        }
        Some(
            self.0
                .exit
                .get_or_init(|| Arc::new(DriverTermination::EndpointLost(endpoint.clone())))
                .clone(),
        )
    }

    /// Wait until this driver (or its parent endpoint on abnormal exit) records
    /// a terminal outcome.
    pub(crate) async fn terminated(&self) -> Arc<DriverTermination> {
        loop {
            if let Some(exit) = self.outcome() {
                return exit;
            }
            let changed = self.0.changed.listen();
            let endpoint = self.0.endpoint.as_ref().map(|ep| ep.0.changed.listen());
            if let Some(exit) = self.outcome() {
                return exit;
            }
            if let Some(endpoint) = endpoint {
                futures_util::future::select(changed, endpoint).await;
            } else {
                changed.await;
            }
        }
    }

    pub(crate) async fn disposed(&self) {
        self.wait_for(&self.0.disposed, &self.0.disposed_event)
            .await;
    }

    pub(crate) async fn handles_disposed(&self) {
        self.wait_for(&self.0.handles_gone, &self.0.handles_event)
            .await;
    }

    async fn wait_for(&self, flag: &AtomicBool, event: &Event) {
        while !flag.load(Ordering::Acquire) {
            let ready = event.listen();
            if flag.load(Ordering::Acquire) {
                return;
            }
            ready.await;
        }
    }

    fn record(&self, exit: DriverTermination) {
        let _ = self.0.exit.set(Arc::new(exit));
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    pub(super) fn set_io_without_notify(&self, error: io::Error) {
        self.record(DriverTermination::Io(error));
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    pub(super) fn set_stopped_without_notify(&self) {
        if self.outcome().is_none() {
            self.record(DriverTermination::Stopped);
        }
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    pub(super) fn set_finished_without_notify(&self, close_reason: Option<DriverReason>) {
        if self.outcome().is_none() {
            let reason = close_reason.or_else(|| self.0.close_reason.get().cloned());
            self.record(DriverTermination::Finished(reason));
        }
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    pub(crate) fn record_io(&self, error: io::Error) {
        self.set_io_without_notify(error);
        self.notify_changed();
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    pub(crate) fn record_stopped(&self) {
        self.set_stopped_without_notify();
        self.notify_changed();
    }

    pub(crate) fn record_finished(&self, close_reason: Option<DriverReason>) {
        if self.outcome().is_none() {
            let reason = close_reason.or_else(|| self.0.close_reason.get().cloned());
            self.record(DriverTermination::Finished(reason));
        }
        self.notify_changed();
    }

    pub(crate) fn notify_changed(&self) {
        self.0.changed.notify(usize::MAX);
    }

    pub(crate) fn mark_disposed(&self) {
        self.0.disposed.store(true, Ordering::Release);
        self.0.disposed_event.notify(usize::MAX);
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn record_for_test(&self, exit: DriverTermination) {
        self.record(exit);
        self.notify_changed();
    }
}

/// Held alongside every local QUIC handle that can outlive a driver, including
/// detached receive streams or `stopped()` futures. Declared after protocol
/// handles so its destructor fires only after every local handle has dropped.
#[derive(Debug)]
pub(crate) struct HandleOwner {
    pub(crate) driver: Driver,
}

impl Drop for HandleOwner {
    fn drop(&mut self) {
        self.driver.0.handles_gone.store(true, Ordering::Release);
        self.driver.0.handles_event.notify(usize::MAX);
    }
}

/// Identifies whether a UDP socket error occurred on an endpoint driver or a
/// per-connection driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DriverRole {
    Endpoint,
    Connection,
}

/// Classification helper for UDP socket error handling across endpoint and
/// connection drivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketOperation {
    Send,
    Receive,
}

/// Returns whether a UDP I/O error during `op` on an endpoint or connection
/// driver should terminate the driver with [`DriverTermination::Io`].
pub(crate) fn should_record_io(role: DriverRole, op: SocketOperation, kind: io::ErrorKind) -> bool {
    // Transient backpressure (`WouldBlock`), signal interruption (`Interrupted`),
    // and unconnected ICMP port-unreachable resets on receive (`ConnectionReset`,
    // e.g. Windows WSAECONNRESET) are never fatal driver failures.
    if matches!(
        (op, kind),
        (SocketOperation::Send, io::ErrorKind::WouldBlock)
            | (SocketOperation::Receive, io::ErrorKind::ConnectionReset)
            | (_, io::ErrorKind::Interrupted)
    ) {
        return false;
    }
    // Endpoint stateless writes are best-effort; connection receives are routed
    // through the endpoint driver.
    match role {
        DriverRole::Endpoint => matches!(op, SocketOperation::Receive),
        DriverRole::Connection => matches!(op, SocketOperation::Send),
    }
}
