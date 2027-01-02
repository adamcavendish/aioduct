//! Thin internal re-export facade for `fuzz_quic_driver` and
//! `fuzz_h3_transport_lifecycle`.
//!
//! Keeps `quic::udp`'s `pub(super)` helpers encapsulated behind thin forwards.

pub mod bridge {
    pub use super::super::bridge::*;
}
pub mod connection {
    pub use super::super::connection::*;
}
pub mod driver_state {
    pub use super::super::driver_state::*;
}
pub mod endpoint {
    use std::sync::Arc;

    use quinn_proto::EndpointConfig;

    use super::super::runtime::QuicRuntime;
    use super::super::udp_api::H3UdpSocket;

    pub use super::super::endpoint::*;

    /// Forward `QuicEndpoint::new_with_rng_seed` without widening it.
    pub fn endpoint_new_with_rng_seed(
        config: EndpointConfig,
        socket: Arc<dyn H3UdpSocket>,
        runtime: Arc<dyn QuicRuntime>,
        rng_seed: Option<[u8; 32]>,
    ) -> QuicEndpoint {
        QuicEndpoint::new_with_rng_seed(config, socket, runtime, rng_seed)
    }
}
pub mod runtime {
    pub use super::super::runtime::*;
}
pub mod stream {
    pub use super::super::stream::*;
}
pub mod udp {
    use std::future::Future;
    use std::io;
    use std::task::{Context, Poll};

    use super::super::udp_api::EcnCodepoint;

    /// Mirror of `quic::udp::MAX_POLL_SEND_RETRIES`.
    pub const MAX_POLL_SEND_RETRIES: usize = super::super::udp::MAX_POLL_SEND_RETRIES;

    /// Forward `quic::udp::ecn_from_proto`.
    pub fn ecn_from_proto(ecn: Option<quinn_proto::EcnCodepoint>) -> Option<EcnCodepoint> {
        super::super::udp::ecn_from_proto(ecn)
    }

    /// Forward `quic::udp::ecn_to_proto`.
    pub fn ecn_to_proto(ecn: Option<EcnCodepoint>) -> Option<quinn_proto::EcnCodepoint> {
        super::super::udp::ecn_to_proto(ecn)
    }

    /// Forward `quic::udp::poll_send_loop`.
    pub fn poll_send_loop<F: Future<Output = io::Result<()>> + Unpin>(
        wait_writable: &mut Option<F>,
        cx: &mut Context<'_>,
        try_send: impl FnMut() -> io::Result<()>,
        make_wait: impl FnMut() -> F,
    ) -> Poll<io::Result<()>> {
        super::super::udp::poll_send_loop(wait_writable, cx, try_send, make_wait)
    }
}
pub mod udp_api {
    pub use super::super::udp_api::*;
}
