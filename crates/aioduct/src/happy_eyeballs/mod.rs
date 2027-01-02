//! Happy Eyeballs v2 (RFC 8305) connection racing.
//!
//! When connecting to a host that resolves to multiple addresses (e.g. both IPv6
//! and IPv4), this module races connections in parallel with staggered starts:
//!
//! 1. Addresses are interleaved by family so neither starves the other. The
//!    family of the first address leads, so a caller preference such as
//!    [`AddressFamily::PreferIpv4`](crate::AddressFamily::PreferIpv4) (which
//!    puts IPv4 first) is honored: `[v4, v6, v4, v6, ...]`. Default resolver
//!    order typically leads with IPv6.
//! 2. The first connection attempt begins immediately.
//! 3. Every 250 ms (the Connection Attempt Delay), the next address is tried
//!    while all previous attempts **stay alive**.
//! 4. The first attempt to connect wins; the other candidates receive a close request.
//! 5. If the most recently started attempt fails before the timer fires, the
//!    next address can start after the RFC 8305 §5 minimum spacing of 10 ms
//!    while any older in-flight attempts stay alive.
//!
//! Dropping the race withdraws interest in its candidates. Each native dial
//! stays supervised until the connector returns and unclaimed I/O is disposed.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

mod driver;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_shim;
mod machine;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use driver::race_while;
pub(crate) use driver::{
    Admission, Attempt, AttemptStart, PendingTcp, observed, race, race_candidates,
    race_candidates_send, race_send, selected,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use driver::{race_while_classified, race_while_classified_send};
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) use machine::interleave_addrs;
pub(crate) use machine::{HAPPY_EYEBALLS_DELAY, MIN_ATTEMPT_DELAY};
