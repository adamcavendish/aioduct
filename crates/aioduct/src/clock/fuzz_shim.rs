//! Thin internal fuzz facade for monotonic clock primitives.
//!
//! Keeps [`MonoClock`] encapsulated as `pub(crate)` behind an opaque newtype
//! while allowing out-of-crate fuzz targets to construct runtime-anchored
//! clocks and sample timestamps.

#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::RuntimeCompletion;

#[cfg(not(target_arch = "wasm32"))]
use super::MonoClock;
pub use crate::core::time::{MonoTime, Timeline};

/// Opaque fuzz wrapper around crate-private [`MonoClock`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub struct FuzzMonoClock(MonoClock);

#[cfg(not(target_arch = "wasm32"))]
impl FuzzMonoClock {
    /// Anchor a new clock at `R::now()`.
    pub fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self(MonoClock::for_runtime::<R>())
    }

    /// Construct a clock backed by a custom monotonic timestamp function.
    pub const fn from_mono_fn(now: fn() -> MonoTime) -> Self {
        Self(MonoClock::from_mono_fn(now))
    }

    /// Sample the current monotonic timestamp on this clock's timeline.
    pub fn now(self) -> MonoTime {
        self.0.now()
    }

    /// Unwrap the inner crate-private [`MonoClock`].
    pub(crate) const fn into_inner(self) -> MonoClock {
        self.0
    }
}
