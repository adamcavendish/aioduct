//! Sans-IO DNS protocol state machines.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, zero-I/O, and
//! portable across all targets including `wasm32` and `__internal-no-runtime`.

#![forbid(unsafe_code)]

pub(crate) mod exchange;
pub(crate) mod lookup;
