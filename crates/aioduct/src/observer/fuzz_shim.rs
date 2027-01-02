//! Thin internal fuzz facade for `fuzz_observer_lifecycle` and `fuzz_happy_eyeballs`.
//!
//! Keeps `observer.rs` clean of `allow(missing_docs)` and keeps
//! `response::Response::from_boxed` encapsulated behind a helper.

use std::task::{Context, Poll};

use bytes::Bytes;
use http::{StatusCode, Uri};
use http_body::{Body, Frame};

use crate::error::AioductError;
use crate::mode::ExecutionMode;
use crate::observer::{ChannelHandoffInfo, ChannelHandoffMode};
use crate::response::{Response, ResponseBody};

pub use super::connection_owner::{
    ConnectAttemptObserver, ConnectAttemptScope, ConnectionObservationOwner, EligibilityChange,
    EstablishmentScope,
};
pub use super::continuation::{
    AcquisitionPhaseScope, AcquisitionPhases, AttemptBackoff, AttemptCleanup, AttemptObserver,
    RateLimitAdmission, RequestAttemptCounter, RequestObservationHandle,
};
pub use super::host::HostRequestObservation;
pub use super::transport::TransportObservation;

/// Forward `ConnectionObservationOwner::detached` without widening `pub(super)`.
pub fn connection_owner_detached(owner: &ConnectionObservationOwner) {
    owner.detached();
}

/// Allocate a [`crate::observer::ConnectionAssociation`] without widening its
/// `pub(crate)` constructor.
pub fn allocate_connection_association() -> crate::observer::ConnectionAssociation {
    crate::observer::ConnectionAssociation::allocate()
}

/// Construct a `#[non_exhaustive]` [`ChannelHandoffInfo`] for fuzzing.
pub fn channel_handoff_info<'a>(
    mode: ChannelHandoffMode,
    protocol: Option<&'a str>,
    status: StatusCode,
) -> ChannelHandoffInfo<'a> {
    ChannelHandoffInfo {
        mode,
        protocol,
        status,
    }
}

/// Poll one frame from `response.body_mut()` without widening `Response::body_mut`.
pub fn response_poll_frame<M: ExecutionMode>(
    response: &mut Response<ResponseBody<M>>,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
    std::pin::Pin::new(response.body_mut()).poll_frame(cx)
}

/// Call `response.body_mut().finish_handoff()` without widening `Response::body_mut`.
pub fn response_finish_handoff<M: ExecutionMode>(response: &mut Response<ResponseBody<M>>) {
    response.body_mut().finish_handoff();
}

/// Construct a `Response<ResponseBody<M>>` from a body and URI without widening
/// `Response::from_boxed` or `ExecutionMode::box_send_body`.
pub fn response_from_body<M, B>(body: B, uri: Uri) -> Response<ResponseBody<M>>
where
    M: ExecutionMode,
    B: Body<Data = Bytes, Error = AioductError> + Send + 'static,
{
    Response::from_boxed(http::Response::new(M::box_send_body(body)), uri)
}
