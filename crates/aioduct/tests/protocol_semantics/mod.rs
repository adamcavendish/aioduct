//! Tests verifying HTTP protocol-specific behavior differences between HTTP/1.1
//! and HTTP/2, as well as TLS-related semantics.

#[cfg(feature = "tokio")]
mod auto_tune;
#[cfg(feature = "tokio")]
mod common;
#[cfg(feature = "tokio")]
mod forwarding_h2c;
#[cfg(all(feature = "tokio", feature = "rustls"))]
mod h2_cancellation;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod idle_h2;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod multi_runtime;
#[cfg(feature = "tokio")]
mod tokio_cases;
#[cfg(feature = "tokio")]
mod upgrade;
