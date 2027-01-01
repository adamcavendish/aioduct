//! Shared deterministic primitives for `aioduct` fuzz targets.
//!
//! Keep business scenarios, protocol mocks, and oracles inside each target
//! directory under `fuzz/fuzz_targets/<target>/` so editing one target only
//! recompiles that binary.

#![forbid(unsafe_code)]

pub mod clock;
pub mod cursor;
pub mod waker;

pub use clock::ManualClock;
pub use cursor::{ByteCursor, SeededRng};
pub use waker::{counting_waker, noop_waker, poll_bounded, poll_once};
