//! Internal multi-runtime QUIC async driver built directly over pure Sans-IO
//! `quinn-proto` and `quinn-udp`, plus `aioduct`-owned UDP socket abstractions.

#![forbid(unsafe_code)]

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(crate) mod driver_state;
pub(crate) mod udp_api;

#[cfg(all(feature = "http3", feature = "rustls"))]
mod connection;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod endpoint;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod runtime;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod stream;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod udp;

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use connection::{
    QuicAcceptBi, QuicAcceptUni, QuicClosed, QuicConnecting, QuicConnection,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use endpoint::QuicEndpoint;
#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) use runtime::BoxUnitFuture;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use runtime::{QuicRuntime, RuntimePollQuic, spawn_blocking_bind};
#[cfg(all(feature = "http3", feature = "rustls"))]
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
