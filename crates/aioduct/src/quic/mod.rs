//! Internal multi-runtime QUIC async driver built directly over pure Sans-IO
//! `quinn-proto`, `quinn-udp`, native completion-based `compio_net::UdpSocket`,
//! and `aioduct`-owned UDP socket abstractions.

#![deny(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(feature = "http3", feature = "doq", feature = "doh3"),
            feature = "rustls"
        ),
        feature = "__fuzz"
    )
))]
mod bridge;
#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "compio",
    feature = "http3",
    feature = "rustls"
))]
#[allow(unsafe_code)]
mod compio_udp;
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(crate) mod driver_state;
#[cfg(all(not(target_arch = "wasm32"), feature = "__fuzz"))]
pub(crate) mod fuzz_shim;
mod stats;
pub(crate) mod udp_api;

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
mod connection;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
mod endpoint;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
mod runtime;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
mod stream;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
mod udp;

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(feature = "http3", feature = "doq", feature = "doh3"),
            feature = "rustls"
        ),
        feature = "__fuzz"
    )
))]
pub(crate) use bridge::QuinnInstantBridge;
#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "compio",
    feature = "http3",
    feature = "rustls"
))]
#[allow(unused_imports)] // Exposed for thread-local HTTP/3 transport endpoints and tests.
pub(crate) use compio_udp::{CompioUdpCloseHandle, CompioUdpSocket};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[allow(unused_imports)] // Local types exposed for thread-local HTTP/3 transport and tests.
pub(crate) use connection::{
    LocalQuicConnecting, LocalQuicConnection, QuicAcceptBi, QuicAcceptUni, QuicClosed,
    QuicConnecting, QuicConnection, QuicOpenUni, QuicZeroRttAccepted,
};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[allow(unused_imports)] // Local types exposed for thread-local HTTP/3 transport and tests.
pub(crate) use endpoint::{LocalQuicEndpoint, LocalUdpSocket, QuicEndpoint};
#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) use runtime::BoxUnitFuture;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[allow(unused_imports)] // Local types exposed for thread-local HTTP/3 transport and tests.
pub(crate) use runtime::{LocalBoxUnitFuture, LocalQuicRuntime, QuicRuntime};
#[cfg(all(feature = "http3", feature = "rustls"))]
#[allow(unused_imports)]
// `RuntimeLocalQuic` and `spawn_blocking_bind_local` exposed for local HTTP/3 endpoints.
pub(crate) use runtime::{
    RuntimeLocalQuic, RuntimePollQuic, spawn_blocking_bind, spawn_blocking_bind_local,
};
pub use stats::{QuicConnectionStats, QuicUdpStats};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
pub(crate) use stream::{
    FinishRejection, QuicChunk, QuicRecvStream, QuicSendStream, QuicStopped, ReadRejection,
    StoppedRejection, WriteRejection,
};
#[cfg(all(test, feature = "compio", feature = "http3", feature = "rustls"))]
pub(crate) use udp::wrap_async_io_udp_socket;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub use udp::wrap_h3_udp_socket;
pub use udp_api::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, H3UdpSocketFactory, UdpRecvMeta, UdpTransmit,
};

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests;
