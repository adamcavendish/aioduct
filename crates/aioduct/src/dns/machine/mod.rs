//! Sans-IO DNS protocol state machines.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, zero-I/O, and
//! portable across all targets including `wasm32` and `__internal-no-runtime`.

#![forbid(unsafe_code)]

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod dnssec_fuzz_harness;
pub(crate) mod exchange;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
pub(crate) mod lookup;
