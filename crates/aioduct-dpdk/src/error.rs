use std::io;

use thiserror::Error;

/// Structured errors returned by `aioduct-dpdk`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DpdkError {
    /// Invalid configuration supplied by the caller.
    #[error("invalid DPDK configuration: {0}")]
    InvalidConfig(String),
    /// Pure-Rust packet engine error.
    #[error("network engine error: {0}")]
    Net(#[from] aioduct_dpdk_net::NetError),
    /// Standard I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// DPDK C ABI call returned a negative errno code.
    #[error("DPDK `{op}` failed with code {code}")]
    Ffi {
        /// Name of the failing DPDK operation.
        op: &'static str,
        /// Negative errno or DPDK error code.
        code: i32,
    },
    /// DPDK EAL was already initialized in this process.
    #[error("DPDK EAL is already initialized in this process")]
    AlreadyInitialized,
    /// Worker thread shut down before fulfilling a control request.
    #[error("DPDK worker thread has stopped")]
    WorkerStopped,
}
