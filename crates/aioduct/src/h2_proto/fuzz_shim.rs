//! Thin internal re-export facade for `fuzz_h2_proto_hpack`.
//!
//! Keeps public [`Http2Config`](crate::http2::Http2Config) constants and
//! [`Protocol`](crate::http2::Protocol) constructors private to the crate while
//! exposing them to out-of-crate fuzz targets.

use crate::http2::{Http2Config, Protocol};

/// Mirror of `Http2Config::MIN_MAX_FRAME_SIZE` (RFC 9113 §4.2).
pub const H2_MIN_MAX_FRAME_SIZE: u32 = Http2Config::MIN_MAX_FRAME_SIZE;
/// Mirror of `Http2Config::MAX_MAX_FRAME_SIZE` (RFC 9113 §4.2).
pub const H2_MAX_MAX_FRAME_SIZE: u32 = Http2Config::MAX_MAX_FRAME_SIZE;
/// Mirror of `Http2Config::DEFAULT_MAX_FRAME_SIZE` (RFC 9113 §4.2).
pub const H2_DEFAULT_MAX_FRAME_SIZE: usize = Http2Config::DEFAULT_MAX_FRAME_SIZE;
/// Mirror of `Http2Config::MAX_FLOW_CONTROL_WINDOW` (RFC 9113 §6.9.1).
pub const H2_MAX_FLOW_CONTROL_WINDOW: u32 = Http2Config::MAX_FLOW_CONTROL_WINDOW;

/// Construct an HTTP/2 `:protocol` extension value without widening `Protocol`.
pub fn protocol_from_str(value: &str) -> Protocol {
    Protocol::from(value)
}

pub mod client {
    pub const MAX_CONTINUATION_FRAMES: usize = super::super::client::MAX_CONTINUATION_FRAMES;
    pub const MAX_PENDING_CONTROL_RESPONSES: usize =
        super::super::client::MAX_PENDING_CONTROL_RESPONSES;
    pub const MAX_NON_PRODUCTIVE_FRAMES: usize = super::super::client::MAX_NON_PRODUCTIVE_FRAMES;
    pub use super::super::client::*;
}
pub mod flow_control {
    pub const MAX_ADAPTIVE_WINDOW: u32 = super::super::flow_control::MAX_ADAPTIVE_WINDOW;
    pub const BDP_MIN_WINDOW: u32 = super::super::flow_control::BDP_MIN_WINDOW;
    pub use super::super::flow_control::*;
}
pub mod frame {
    pub use super::super::frame::*;
}
pub mod headers {
    pub use super::super::headers::*;
}
pub mod hpack {
    pub use super::super::hpack::*;
}
pub mod hpack_fuzz {
    pub use super::super::hpack::fuzz_access::*;
}
pub mod settings {
    pub use super::super::settings::*;
}
pub mod shim {
    pub use super::{
        H2_DEFAULT_MAX_FRAME_SIZE, H2_MAX_FLOW_CONTROL_WINDOW, H2_MAX_MAX_FRAME_SIZE,
        H2_MIN_MAX_FRAME_SIZE, protocol_from_str,
    };
}
