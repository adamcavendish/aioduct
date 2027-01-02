//! Pure safe Rust RFC 9293 / 3168 / 7323 / 2018 / 2883 / 6298 / 8257 / 8985 / 9438 TCP engine.
//!
//! All protocol state lives inside the per-worker [`TcpTable`] with zero `unsafe`
//! code, exposing [`DpdkTcpStream`] (`aioduct::io::{PollRead, PollWrite}`), [`DpdkTcpConnect`],
//! and [`DpdkTcpListener`] for asynchronous HTTP/1.1, HTTP/2, and WebSocket I/O.

/// Pluggable TCP congestion control ([`CongestionControl`] trait, RFC 9438 [`Cubic`],
/// RFC 8257 [`Dctcp`], and delay-based [`Swift`]).
pub mod cc;
pub(crate) mod reass;
pub(crate) mod ring;
pub(crate) mod rtx;
/// Wrapping 32-bit TCP sequence numbers and RFC 7323 PAWS timestamps.
pub mod seq;
/// Async user-space TCP stream, connect future, and passive listener handles.
pub mod socket;
/// Per-worker TCP connection, listener, and `TIME_WAIT` table.
pub mod table;
pub(crate) mod tcb;
#[cfg(test)]
mod tests;
pub(crate) mod timer;

pub use cc::{CongestionControl, Cubic, Dctcp, DctcpConfig, EcnAckFeedback, Swift, SwiftConfig};
pub use seq::SeqNum;
pub use socket::{
    AcceptFuture, DpdkTcpConnect, DpdkTcpListener, DpdkTcpStream, TcpConnStats, TcpWorkerStats,
};
pub use table::{CcFactory, EcnMode, TcpConfig, TcpPortEvent, TcpTable, TcpTuple};
pub use tcb::TcpState;
