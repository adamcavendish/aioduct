//! Thin internal re-export facade for `fuzz_h3_transport_lifecycle`.
//!
//! Keeps cross-subsystem infrastructure types (`clock::MonoClock`,
//! `runtime::task_group::TaskGroup`, `body::BoxBodySend`) and `pub(super)`
//! internals encapsulated behind thin wrappers.

use bytes::Bytes;
use http_body::Body;

use crate::body::{BoxBodySend, box_send_body as inner_box_send_body};
use crate::clock::fuzz_shim::FuzzMonoClock;
use crate::error::{AioductError, HttpProtocolError};
use crate::quic::driver_state::Driver;
use crate::runtime::fuzz_shim::FuzzTaskGroup;

use super::connection::WriteProgress;
use super::lifecycle::Lifecycle;
use super::request_open::OpeningBody;

/// Re-export of the crate-private boxed send body type used by fuzz targets.
pub type FuzzBoxBodySend = BoxBodySend;

/// Wrap a `Send` HTTP body into [`FuzzBoxBodySend`].
pub fn box_send_body<B>(body: B) -> FuzzBoxBodySend
where
    B: Body<Data = Bytes, Error = AioductError> + Send + 'static,
{
    inner_box_send_body(body)
}

/// Opaque wrapper around the `oneshot::Receiver` paired with [`OpeningBody`].
pub struct FuzzReturnReceiver(futures_channel::oneshot::Receiver<Box<http::Request<BoxBodySend>>>);

impl FuzzReturnReceiver {
    /// Attempt to receive the returned request without blocking.
    pub fn try_recv(&mut self) -> Option<Box<http::Request<FuzzBoxBodySend>>> {
        self.0.try_recv().ok().flatten()
    }
}

/// Construct an [`OpeningBody`] with an optional opaque return channel.
pub fn opening_body_prepare(
    request: http::Request<FuzzBoxBodySend>,
    with_return_channel: bool,
) -> (OpeningBody, Option<FuzzReturnReceiver>) {
    if with_return_channel {
        let (tx, rx) = futures_channel::oneshot::channel();
        (
            OpeningBody::prepare(request, Some(tx)),
            Some(FuzzReturnReceiver(rx)),
        )
    } else {
        (OpeningBody::prepare(request, None), None)
    }
}

/// Forward `HttpProtocolError::is_h3_no_error_equivalent` without widening it.
pub fn is_h3_no_error_equivalent(err: &HttpProtocolError) -> bool {
    err.is_h3_no_error_equivalent()
}

/// Forward `HttpProtocolError::is_h3_or_quic` without widening it.
pub fn is_h3_or_quic(err: &HttpProtocolError) -> bool {
    err.is_h3_or_quic()
}

/// Forward `HttpProtocolError::is_h3_connection_unusable` without widening it.
pub fn is_h3_connection_unusable(err: &HttpProtocolError) -> bool {
    err.is_h3_connection_unusable()
}

/// Forward `HttpProtocolError::is_h3_endpoint_failure` without widening it.
pub fn is_h3_endpoint_failure(err: &HttpProtocolError) -> bool {
    err.is_h3_endpoint_failure()
}

/// Forward `HttpProtocolError::is_h3_recoverable_close` without widening it.
pub fn is_h3_recoverable_close(err: &HttpProtocolError) -> bool {
    err.is_h3_recoverable_close()
}

/// Forward `HttpProtocolError::is_h3_eligible_opening_error` without widening it.
pub fn is_h3_eligible_opening_error(err: &HttpProtocolError) -> bool {
    err.is_h3_eligible_opening_error()
}

/// Construct a [`WriteProgress`] bound to `clock`.
pub fn write_progress_with_clock(clock: FuzzMonoClock) -> WriteProgress {
    WriteProgress::with_clock(clock.into_inner())
}

/// Construct a [`Lifecycle`] bound to `driver` and `tasks`.
pub fn lifecycle_new(driver: Driver, tasks: FuzzTaskGroup) -> Lifecycle {
    Lifecycle::new(driver, tasks.into_inner())
}

pub mod admission {
    pub use super::super::admission::*;
}
pub mod connection {
    pub use super::super::connection::*;
}
pub mod error {
    pub use super::super::error::*;
}
pub mod handshake {
    pub use super::super::handshake::*;
}
pub mod lifecycle {
    pub use super::super::lifecycle::*;
}
pub mod ownership {
    pub use super::super::ownership::*;
}
pub mod request {
    pub use super::super::request::*;
}
pub mod request_open {
    pub use super::super::request_open::*;
}
pub mod response {
    pub use super::super::response::*;
}
pub mod shim {
    pub use super::{
        FuzzBoxBodySend, FuzzReturnReceiver, box_send_body, is_h3_connection_unusable,
        is_h3_eligible_opening_error, is_h3_endpoint_failure, is_h3_no_error_equivalent,
        is_h3_or_quic, is_h3_recoverable_close, lifecycle_new, opening_body_prepare,
        write_progress_with_clock,
    };
}
