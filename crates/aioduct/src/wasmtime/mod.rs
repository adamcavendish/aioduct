//! Host-side Wasmtime WASI HTTP adapter backed by native `aioduct`.
//!
//! This module is for hosts embedding WASI Preview 2 components with
//! `wasi:http`. Guests keep using `aioduct::WasiClient`; the host installs
//! `WasiHttpHost` as the Wasmtime HTTP hook and owns transport trust policy.
//!
//! The default feature set is empty. Enable exactly the native host transport
//! runtime you want to use, such as `tokio`, `smol`, or `compio`, plus a rustls
//! provider when the native transport needs TLS.
//!
//! Runnable host examples live under `examples/wasmtime-host` in the workspace.
//! They show a WASI guest component using `aioduct::WasiClient` while the host
//! validates origin policy, injects a host-owned header, and forwards through
//! Tokio, smol, or compio native transports.

#![deny(missing_docs)]

#[cfg(feature = "wasmtime")]
mod body;
#[cfg(feature = "wasmtime")]
mod host;
#[cfg(feature = "wasmtime")]
mod policy;
pub(crate) mod policy_core;
#[cfg(feature = "wasmtime")]
mod transport;

#[cfg(feature = "wasmtime")]
pub use host::{WasiHttpHost, WasiHttpHostBuilder};
#[cfg(feature = "wasmtime")]
pub use policy::{ExactOriginPolicy, RejectionReason, WasiHostError};
#[cfg(all(feature = "wasmtime", feature = "smol"))]
pub use transport::SmolTransportBuilder;
#[cfg(all(feature = "wasmtime", feature = "tokio"))]
pub use transport::TokioTransportBuilder;
#[cfg(feature = "wasmtime")]
pub use transport::WasiHostTransport;
#[cfg(all(feature = "wasmtime", feature = "compio"))]
pub use transport::{CompioHostTransport, CompioTransportBuilder};

#[cfg(all(feature = "wasmtime", test))]
pub(crate) use body::map_forward_error_with_slot;
#[cfg(feature = "wasmtime")]
pub(crate) use body::{
    DeadlineBody, RequestBodyErrorSlot, RequestLimitBody, ResponseLimitBody, map_aioduct_error,
    map_wasi_body_error_into_slot,
};
#[cfg(all(feature = "wasmtime", test))]
pub(crate) use policy::RejectionObserver;

#[cfg(feature = "wasmtime")]
mod sealed {
    use std::sync::Arc;

    use ::wasmtime_wasi_http::p2::body::HyperIncomingBody;

    use super::RejectionReason;
    use super::transport::{BoxFuture, HostForwardOptions, HostResponse};
    use crate::clock::MonoClock;
    use crate::core::time::MonoTime;

    /// Internal sealed transport contract backing
    /// [`WasiHostTransport`](crate::wasmtime::WasiHostTransport).
    #[allow(private_interfaces)]
    pub trait Sealed: Send + Sync + 'static {
        /// Forward a validated WASI HTTP request through native aioduct.
        fn forward_wasi_http(
            &self,
            request: http::Request<crate::body::BoxBodySend>,
            options: HostForwardOptions,
        ) -> BoxFuture<Result<HostResponse, crate::AioductError>>;

        /// Return this transport's monotonic clock handle.
        fn clock(&self) -> MonoClock;

        /// Enforce an absolute host deadline on a response body using this
        /// transport's runtime clock and timer.
        fn apply_response_deadline(
            &self,
            body: HyperIncomingBody,
            deadline: MonoTime,
            rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
        ) -> HyperIncomingBody;
    }
}

#[cfg(all(feature = "wasmtime", test))]
mod tests;
