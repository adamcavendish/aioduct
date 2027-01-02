//! Thin internal fuzz facade for runtime task-group primitives.
//!
//! Keeps [`TaskGroup`] encapsulated as `pub(crate)` behind an opaque newtype
//! while allowing out-of-crate fuzz targets to drive lifecycle retirement
//! transitions.

use super::task_group::{CloseOnDrop, TaskGroup};
pub use super::transport::{DialTicket, DisposalReceipt, connect_send};

/// Start a [`DialTicket`] and immediately signal its return channel, returning
/// the active [`crate::runtime::TransportLifetime`] for fuzz scripts.
pub fn dial_ticket_start(ticket: DialTicket) -> Option<crate::runtime::TransportLifetime> {
    let Ok((lifetime, returned)) = ticket.start() else {
        return None;
    };
    let _ = returned.send(());
    Some(lifetime)
}

/// Opaque fuzz wrapper around crate-private [`CloseOnDrop`].
pub struct FuzzCloseOnDrop(CloseOnDrop);

impl FuzzCloseOnDrop {
    /// Return whether the owning task group has begun closing.
    pub fn is_closing(&self) -> bool {
        self.0.is_closing()
    }

    /// Unwrap the inner crate-private [`CloseOnDrop`].
    pub(crate) fn into_inner(self) -> CloseOnDrop {
        self.0
    }
}

/// Opaque fuzz wrapper around crate-private [`TaskGroup`].
#[derive(Clone, Default)]
pub struct FuzzTaskGroup(TaskGroup);

impl FuzzTaskGroup {
    /// Return whether retirement or closing has begun.
    pub fn is_closing(&self) -> bool {
        self.0.is_closing()
    }

    /// Mark the group as retired by the connection pool.
    pub fn retire(&self) {
        self.0.retire();
    }

    /// Return whether this group was retired by the connection pool.
    pub fn retired_by_pool(&self) -> bool {
        self.0.retired_by_pool()
    }

    /// Close the task group.
    pub fn close(&self) {
        self.0.close();
    }

    /// Create an opaque close-on-drop guard for this task group.
    pub fn close_on_drop(&self) -> FuzzCloseOnDrop {
        FuzzCloseOnDrop(self.0.close_on_drop())
    }

    /// Borrow the inner crate-private [`TaskGroup`].
    pub(crate) fn inner(&self) -> &TaskGroup {
        &self.0
    }

    /// Unwrap the inner crate-private [`TaskGroup`].
    pub(crate) fn into_inner(self) -> TaskGroup {
        self.0
    }
}
