//! Pure Sans-IO DNS transport protocol modules and shared persistent-connection
//! reuse and retry vocabulary.
//!
//! Runtime-free, socket-free, lock-free, `async`-free, and
//! `#![forbid(unsafe_code)]`, portable across all targets including `wasm32`
//! and `--features __internal-no-runtime`.

#![forbid(unsafe_code)]

#[cfg(any(
    feature = "doh",
    feature = "doh3",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doh;
#[cfg(any(
    feature = "doh3",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doh3;
#[cfg(any(
    feature = "doq",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doq;
pub(crate) mod framed;
pub(crate) mod pool;
pub(crate) mod pool_conn;

use std::io::ErrorKind;

/// RFC 9000 §20.1 QUIC transport `NO_ERROR` close code (`0x00`), shared by DoQ
/// and DoH3 connection retry classifiers.
#[cfg(any(
    feature = "doq",
    feature = "doh3",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
const QUIC_TRANSPORT_NO_ERROR: u64 = 0x0;

/// Whether a pooled DNS exchange is using a freshly dialed connection or a
/// reused/coalesced connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnReuse {
    Fresh,
    Reused,
}

/// Whether a failed pooled DNS exchange attempt may be retried transparently on
/// a fresh connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDisposition {
    /// One transparent retry on a fresh connection is safe.
    Retryable,
    /// Failure must surface immediately without retrying on a fresh connection.
    Terminal,
}

/// Pool eviction action for a multiplexed HTTP/2 DoH connection after a
/// request failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum H2ConnAction {
    Keep,
    Evict,
}

/// Returns `true` for I/O errors caused by a peer closing or resetting a
/// reused persistent DNS connection (stale keep-alive, close-after-one
/// server). Deliberately excludes permanent local errors (`PermissionDenied`,
/// `InvalidInput`), post-handshake TLS protocol errors (`InvalidData`), and
/// timeouts so real failures are never masked.
fn is_retryable_reused_io_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
            | ErrorKind::WriteZero
    )
}
