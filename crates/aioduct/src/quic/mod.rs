//! Internal multi-runtime QUIC async driver built directly over pure Sans-IO
//! `quinn-proto` and `quinn-udp`, plus `aioduct`-owned UDP socket abstractions.

#![forbid(unsafe_code)]

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(crate) mod driver_state;
#[cfg(all(not(target_arch = "wasm32"), feature = "__fuzz"))]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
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
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
pub(crate) use connection::{
    QuicAcceptBi, QuicAcceptUni, QuicClosed, QuicConnecting, QuicConnection,
};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
pub(crate) use endpoint::QuicEndpoint;
#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) use runtime::BoxUnitFuture;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
pub(crate) use runtime::QuicRuntime;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use runtime::{RuntimePollQuic, spawn_blocking_bind};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(unused_imports))]
pub(crate) use stream::{
    FinishRejection, QuicChunk, QuicRecvStream, QuicSendStream, QuicStopped, ReadRejection,
    WriteRejection,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub use udp::wrap_h3_udp_socket;
pub use udp_api::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, H3UdpSocketFactory, UdpRecvMeta, UdpTransmit,
};

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests;
