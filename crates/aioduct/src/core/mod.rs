//! Private pure Sans-IO building blocks shared across internal state machines.
//!
//! Modules under `core` perform zero I/O, spawn zero tasks, take zero locks,
//! and never read ambient clocks or OS entropy.

#![forbid(unsafe_code)]

pub(crate) mod entropy;
pub(crate) mod time;
