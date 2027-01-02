//! Runtime-agnostic pure Sans-IO HTTP/3 client protocol engine (RFC 9114,
//! RFC 9204, RFC 9220, and RFC 9000 §16).
//!
//! This module contains zero async runtime dependencies, zero `quinn` or `h3`
//! crate dependencies, zero ambient clocks, zero socket I/O, and zero `unsafe`
//! code so every wire parser, frame state transition, QPACK codec, and RFC
//! invariant can be verified deterministically under unit tests, fuzzers, and
//! Miri, and drives aioduct's `quinn-proto` QUIC driver without transport coupling.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

pub(crate) mod control;
pub(crate) mod error;
pub(crate) mod frame;
pub(crate) mod headers;
pub(crate) mod qpack;
pub(crate) mod settings;
pub(crate) mod stream;
pub(crate) mod varint;

#[cfg(feature = "__fuzz")]
pub(crate) mod fuzz_shim;

#[cfg(test)]
mod tests;
