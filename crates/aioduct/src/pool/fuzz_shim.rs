//! Thin internal fuzz facade for connection pool metrics and permits.
//!
//! Keeps [`ConnectionMetrics`] and [`ActiveStreamPermit`](super::ActiveStreamPermit)
//! encapsulated as `pub(crate)` behind opaque newtypes so out-of-crate fuzz
//! targets can observe lifecycle counters without widening pool internals.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use crate::error::AioductError;
use crate::observer::{ConnectionObservationOwner, Observer};

pub use super::ProtocolHint;
use super::connection::{ActiveStreamPermit, ConnectionMetrics};
pub use super::h2_exchange::FuzzH2PermitProbe;

/// Opaque fuzz wrapper around crate-private [`ActiveStreamPermit`].
pub struct FuzzActiveStreamPermit(ActiveStreamPermit);

impl FuzzActiveStreamPermit {
    /// Construct a legacy synthetic permit incrementing `active` until dropped.
    pub fn legacy_for_fuzz(active: Arc<AtomicUsize>) -> Self {
        Self(ActiveStreamPermit::legacy_for_fuzz(active))
    }

    /// Unwrap the inner crate-private [`ActiveStreamPermit`].
    pub(crate) fn into_inner(self) -> ActiveStreamPermit {
        self.0
    }
}

/// Opaque fuzz wrapper around crate-private `Arc<ConnectionMetrics>`.
#[derive(Clone)]
pub struct FuzzConnectionMetrics(Arc<ConnectionMetrics>);

impl FuzzConnectionMetrics {
    /// Build metrics attached to `observer`, or `None` if the observer does
    /// not subscribe to connection lifecycle events.
    pub fn from_observer<O: Observer>(observer: &O) -> Option<Self> {
        let owner = ConnectionObservationOwner::new(observer)?;
        Some(Self(Arc::new(ConnectionMetrics::new(Some(owner)))))
    }

    /// Record connection closure with an optional terminal error.
    pub fn observe_closed(&self, error: Option<AioductError>) {
        self.0.observe_closed(error);
    }

    /// Wrap an existing crate-private `Arc<ConnectionMetrics>`.
    pub(crate) fn from_arc(arc: Arc<ConnectionMetrics>) -> Self {
        Self(arc)
    }

    /// Unwrap the inner crate-private `Arc<ConnectionMetrics>`.
    pub(crate) fn into_arc(self) -> Arc<ConnectionMetrics> {
        self.0
    }
}
