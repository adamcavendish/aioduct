//! Pure Sans-IO DNS transport protocol modules and shared persistent-connection
//! reuse and retry vocabulary.
//!
//! Runtime-free, socket-free, lock-free, `async`-free, and
//! `#![forbid(unsafe_code)]`, portable across all targets including `wasm32`
//! and `--features __internal-no-runtime`.

#![forbid(unsafe_code)]

pub(crate) mod framed;

use std::io::ErrorKind;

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
pub(crate) enum RetryDisposition {
    Retryable,
    Terminal,
}

/// Returns `true` for I/O errors caused by a peer closing or resetting a
/// reused persistent DNS connection (stale keep-alive, close-after-one
/// server). Deliberately excludes permanent local errors (`PermissionDenied`,
/// `InvalidInput`), post-handshake TLS protocol errors (`InvalidData`), and
/// timeouts so real failures are never masked.
pub(crate) fn is_retryable_reused_io_kind(kind: ErrorKind) -> bool {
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
