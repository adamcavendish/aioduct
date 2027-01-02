//! Thin internal fuzz facade for runtime task-group primitives.
//!
//! Keeps [`TaskGroup`] encapsulated as `pub(crate)` behind an opaque newtype
//! while allowing out-of-crate fuzz targets to drive lifecycle retirement
//! transitions.

use super::task_group::TaskGroup;
pub use super::transport::{DialTicket, DisposalReceipt, connect_send};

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

    /// Unwrap the inner crate-private [`TaskGroup`].
    pub(crate) fn into_inner(self) -> TaskGroup {
        self.0
    }
}
