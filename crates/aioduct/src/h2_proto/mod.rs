//! Runtime-agnostic Sans-IO HTTP/2 client protocol engine (RFC 9113, RFC 7541,
//! and RFC 8441).
//!
//! This module contains zero async runtime dependencies, zero ambient clocks
//! (all timing uses explicit [`crate::core::time::MonoTime`]), zero socket I/O,
//! and zero `unsafe` code so every state transition and wire parser can be
//! verified deterministically under unit tests, fuzzers, and Miri.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

pub(crate) mod client;
pub(crate) mod flow_control;
pub(crate) mod frame;
pub(crate) mod headers;
pub(crate) mod hpack;
pub(crate) mod settings;

#[cfg(feature = "__fuzz")]
pub(crate) mod fuzz_shim;

#[cfg(test)]
mod tests;
