//! Runtime-agnostic HTTP/2 client transport built on [`crate::h2_proto`].
//!
//! Symmetric with [`crate::h3_transport`]: exposes a cloneable handle
//! ([`H2Connection<B>`]), non-generic control plane ([`H2Control`]), streaming
//! body ([`H2RecvBody`]), bidirectional tunnel ([`H2UpgradeIo`]), and a
//! single-task zero-`unsafe` driver ([`H2Driver`]).

#![forbid(unsafe_code)]

mod body;
pub(crate) mod driver;
pub(crate) mod error;
pub(crate) mod state;
mod upgrade;

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod fuzz_harness;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Buf;
use http_body::Body;
use hyper::rt::{Read, Write};

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::{LocalSettings, PeerConnectProtocolState};
#[cfg(test)]
use crate::http2::Http2Config;
#[cfg(test)]
use crate::runtime::RuntimeCompletion;

pub(crate) use body::H2RecvBody;
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) use driver::FixedH2Clock;
#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
pub(crate) use driver::FnNowH2Clock;
use driver::H2DriverCore;
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) use driver::RuntimeH2Clock;
pub(crate) use driver::{ErasedRuntimeH2ClockLocal, ErasedRuntimeH2ClockSend, H2Clock, H2Driver};
pub(crate) use error::IntoH2BodyError;
pub(crate) use state::{H2Control, H2OpenedResponse, MetricsAttachOutcome};
use state::{
    H2SubmitQueue, ResponseCancelOutcome, ResponseReceiver, StreamSubmitFailure, SubmittedRequest,
    recv_release_batch_for_windows, response_channel,
};
pub(crate) use upgrade::H2UpgradeIo;

/// Structured error outcome of submitting a request on an [`H2Connection`].
pub(crate) enum H2SendOutcome<B> {
    /// Connection was already known closed/broken before queuing or opening a
    /// stream; the original request is returned intact synchronously.
    PreSubmitRejected {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    /// Request was queued while the connection was open, then the connection
    /// closed or received `GOAWAY` before opening a stream; original request is
    /// returned intact.
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    /// Stream was opened, but the peer provably did not process it (RFC 9113
    /// §6.8 `GOAWAY` with `stream_id > last_stream_id`, §8.7
    /// `RST_STREAM(REFUSED_STREAM)`, or stream-ID exhaustion before opening).
    ProvenUnprocessed(AioductError),
    /// Single-stream failure cleanly removed from the connection while the
    /// parent HTTP/2 connection remained healthy (local request validation
    /// error, isolated upload error, oversized response headers, or
    /// stream-local protocol error). Peer `RST_STREAM` resets use
    /// `ProvenUnprocessed` (`REFUSED_STREAM`) or `Failed` so the pool's
    /// reset-retirement policy still applies.
    StreamRejected(AioductError),
    /// Stream or connection failed ambiguously or with a non-recoverable error.
    Failed(AioductError),
}

impl<B> std::fmt::Debug for H2SendOutcome<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreSubmitRejected { error, .. } => f
                .debug_struct("PreSubmitRejected")
                .field("error", error)
                .finish(),
            Self::Recovered { error, .. } => {
                f.debug_struct("Recovered").field("error", error).finish()
            }
            Self::ProvenUnprocessed(error) => {
                f.debug_tuple("ProvenUnprocessed").field(error).finish()
            }
            Self::StreamRejected(error) => f.debug_tuple("StreamRejected").field(error).finish(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
impl<B> H2SendOutcome<B> {
    pub(crate) fn into_error(self) -> AioductError {
        match self {
            Self::PreSubmitRejected { error, .. }
            | Self::Recovered { error, .. }
            | Self::ProvenUnprocessed(error)
            | Self::StreamRejected(error)
            | Self::Failed(error) => error,
        }
    }
}

/// Opaque keep-alive token cloned from [`H2Connection`] so a connection pool
/// keeps the driver alive across cache eviction while live exchanges (such as
/// unread response bodies) still hold leases on the connection.
pub(crate) struct H2KeepAlive {
    control: Arc<H2Control>,
}

impl H2KeepAlive {
    fn new(control: Arc<H2Control>) -> Self {
        control.acquire_sender();
        Self { control }
    }
}

impl Clone for H2KeepAlive {
    fn clone(&self) -> Self {
        self.control.acquire_sender();
        Self {
            control: Arc::clone(&self.control),
        }
    }
}

impl Drop for H2KeepAlive {
    fn drop(&mut self) {
        self.control.release_sender();
    }
}

/// Cloneable multiplexed HTTP/2 client connection handle.
pub(crate) struct H2Connection<B> {
    keep_alive: H2KeepAlive,
    submit_queue: Arc<H2SubmitQueue<B>>,
}

impl<B> Clone for H2Connection<B> {
    fn clone(&self) -> Self {
        Self {
            keep_alive: self.keep_alive.clone(),
            submit_queue: Arc::clone(&self.submit_queue),
        }
    }
}

impl<B> H2Connection<B> {
    pub(crate) fn is_ready(&self) -> bool {
        self.keep_alive.control.is_accepting()
    }

    pub(crate) fn is_closed(&self) -> bool {
        !self.keep_alive.control.is_accepting()
    }

    pub(crate) fn control(&self) -> &Arc<H2Control> {
        &self.keep_alive.control
    }

    pub(crate) fn keep_alive(&self) -> H2KeepAlive {
        self.keep_alive.clone()
    }

    pub(crate) fn wait_connect_protocol(
        &self,
    ) -> impl Future<Output = PeerConnectProtocolState> + use<B> {
        let control = Arc::clone(&self.keep_alive.control);
        async move { control.wait_connect_protocol().await }
    }

    /// Send a request on a fresh or non-pooled connection, surfacing exact
    /// `ProvenUnprocessed` evidence when the server rejects or cuts off the
    /// stream via `GOAWAY last_stream_id` or `REFUSED_STREAM`.
    pub(crate) fn send_request(
        &self,
        request: http::Request<B>,
    ) -> impl Future<Output = Result<H2OpenedResponse, H2SendOutcome<B>>> + use<B> {
        self.submit_internal(request, false)
    }

    /// Attempt to send a request on a pooled connection with synchronous
    /// pre-submit admission rejection and exact intact-request recovery if the
    /// connection closes before opening a stream.
    pub(crate) fn try_send_request(
        &self,
        request: http::Request<B>,
    ) -> impl Future<Output = Result<H2OpenedResponse, H2SendOutcome<B>>> + use<B> {
        self.submit_internal(request, true)
    }

    fn submit_internal(
        &self,
        request: http::Request<B>,
        recover_on_pre_submit: bool,
    ) -> impl Future<Output = Result<H2OpenedResponse, H2SendOutcome<B>>> + use<B> {
        let control = Arc::clone(&self.keep_alive.control);
        let (responder, rx) = response_channel();

        let submitted = SubmittedRequest {
            request,
            responder,
            recover_on_pre_submit,
        };

        let immediate_rejection = match self.submit_queue.try_submit(submitted, &control) {
            Ok(()) => None,
            Err(rejected) => {
                let (submitted, error) = *rejected;
                Some(if recover_on_pre_submit {
                    H2SendOutcome::PreSubmitRejected {
                        error,
                        request: Box::new(submitted.request),
                    }
                } else if control.is_stream_id_exhausted()
                    || error
                        .http_protocol()
                        .is_some_and(crate::HttpProtocolError::is_remote_h2_goaway)
                {
                    H2SendOutcome::ProvenUnprocessed(error)
                } else {
                    H2SendOutcome::Failed(error)
                })
            }
        };

        PendingH2Response {
            immediate_rejection,
            rx: Some(rx),
            control,
            completed: false,
        }
    }
}

struct PendingH2Response<B> {
    immediate_rejection: Option<H2SendOutcome<B>>,
    rx: Option<ResponseReceiver<B>>,
    control: Arc<H2Control>,
    completed: bool,
}

impl<B> Unpin for PendingH2Response<B> {}

impl<B> Future for PendingH2Response<B> {
    type Output = Result<H2OpenedResponse, H2SendOutcome<B>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(err) = this.immediate_rejection.take() {
            this.completed = true;
            return Poll::Ready(Err(err));
        }
        let Some(rx) = this.rx.as_ref() else {
            this.completed = true;
            return Poll::Ready(Err(H2SendOutcome::Failed(
                this.control
                    .terminal_error()
                    .unwrap_or_else(error::connection_closed_error),
            )));
        };
        match rx.poll_response(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(opened))) => {
                this.completed = true;
                this.rx = None;
                Poll::Ready(Ok(opened))
            }
            Poll::Ready(Some(Err(failure))) => {
                this.completed = true;
                this.rx = None;
                let outcome = match failure {
                    StreamSubmitFailure::Recovered { error, request } => {
                        H2SendOutcome::Recovered { error, request }
                    }
                    StreamSubmitFailure::ProvenUnprocessed(error) => {
                        H2SendOutcome::ProvenUnprocessed(error)
                    }
                    StreamSubmitFailure::StreamRejected(error) => {
                        H2SendOutcome::StreamRejected(error)
                    }
                    StreamSubmitFailure::Failed(error) => H2SendOutcome::Failed(error),
                };
                Poll::Ready(Err(outcome))
            }
            Poll::Ready(None) => {
                this.completed = true;
                this.rx = None;
                let err = this
                    .control
                    .terminal_error()
                    .unwrap_or_else(error::connection_closed_error);
                Poll::Ready(Err(H2SendOutcome::Failed(err)))
            }
        }
    }
}

impl<B> Drop for PendingH2Response<B> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let Some(rx) = self.rx.take() else {
            return;
        };
        // Mark the slot canceled and drop any late `H2OpenedResponse` BEFORE
        // reading `stream_id` (`SeqCst`, paired with `publish_stream_id` ->
        // `is_canceled` in `H2DriverCore::open_submitted_requests`). Even when a
        // late complete response raced into `ResponseSlot`, an open full-duplex
        // upload still needs `RST_STREAM(CANCEL)` (a no-op on already-closed streams).
        match rx.cancel() {
            ResponseCancelOutcome::CancelStream(stream_id) => {
                self.control.reset_stream(stream_id, Reason::Cancel);
            }
            ResponseCancelOutcome::NotOpened => {
                self.control.wake_driver();
            }
            ResponseCancelOutcome::LateErrorDropped => {}
        }
    }
}

/// Construct an HTTP/2 client handle + single-task driver using any
/// [`RuntimeCompletion`] runtime clock.
#[cfg(test)]
pub(crate) fn handshake<R, S, B>(
    io: S,
    config: Option<&Http2Config>,
) -> (H2Connection<B>, H2Driver<RuntimeH2Clock<R>, S, B>)
where
    R: RuntimeCompletion,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    handshake_with_clock_instance(
        RuntimeH2Clock::<R>::default(),
        io,
        LocalSettings::from_config(config),
    )
}

/// Construct an HTTP/2 client handle + single-task driver with an explicit
/// default-constructible [`H2Clock`] and [`LocalSettings`] (used by DoH and
/// deterministic tests).
#[cfg(any(feature = "doh", feature = "__fuzz"))]
pub(crate) fn handshake_with_clock<C, S, B>(
    io: S,
    local: LocalSettings,
) -> (H2Connection<B>, H2Driver<C, S, B>)
where
    C: H2Clock + Default,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    handshake_with_clock_instance(C::default(), io, local)
}

/// Non-generic-over-`(C, S)` core construction for [`handshake_with_clock_instance`]
/// so `H2Control`, `H2SubmitQueue`, `H2KeepAlive`, and `H2DriverCore<B>` build
/// once per body type `B` without an extra `bind_clock_opt` lock acquisition.
fn handshake_core<B>(
    local: LocalSettings,
    now: MonoTime,
    control_clock: Option<MonoClock>,
) -> (H2Connection<B>, Box<H2DriverCore<B>>)
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    let recv_release_batch = recv_release_batch_for_windows(
        local.initial_stream_window_size,
        local.initial_connection_window_size,
    );
    let control = Arc::new(H2Control::for_driver(
        local.max_send_buf_size,
        recv_release_batch,
        control_clock,
    ));
    let submit_queue = Arc::new(H2SubmitQueue::new());
    let core = Box::new(H2DriverCore::new(
        local,
        now,
        Arc::clone(&control),
        Arc::clone(&submit_queue),
    ));
    let conn = H2Connection {
        keep_alive: H2KeepAlive::new(control),
        submit_queue,
    };
    (conn, core)
}

/// Construct an HTTP/2 client handle + single-task driver with an explicit
/// [`H2Clock`] value and [`LocalSettings`].
#[inline]
pub(crate) fn handshake_with_clock_instance<C, S, B>(
    clock: C,
    io: S,
    local: LocalSettings,
) -> (H2Connection<B>, H2Driver<C, S, B>)
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    let now = clock.now();
    let control_clock = clock.control_clock();
    let (conn, core) = handshake_core(local, now, control_clock);
    (conn, H2Driver::from_core(clock, io, core))
}
