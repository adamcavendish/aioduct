//! Thin internal re-export facade for `fuzz_h2_transport_lifecycle`.
//!
//! Keeps public (`http2::Protocol`) and cross-subsystem infrastructure types
//! (`clock::MonoClock`, `pool::ConnectionMetrics`, `pool::ActiveStreamPermit`,
//! `observer::ConnectionObservationOwner`, and
//! `h2_transport::driver::{H2Clock, H2Driver, RuntimeH2Clock}`) encapsulated as
//! `pub(crate)` behind opaque newtypes and thin wrapper functions.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Buf;
use http_body::Body;

use crate::clock::fuzz_shim::FuzzMonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::settings::{LocalSettings, PeerConnectProtocolState};
use crate::http2::Protocol;
use crate::io::{PollRead, PollWrite};
use crate::pool::fuzz_h2_permit;
use crate::pool::fuzz_shim::{FuzzConnectionMetrics, FuzzH2PermitProbe};
use crate::runtime::RuntimeCompletion;

use super::driver::{H2Driver, RuntimeH2Clock};
use super::error::IntoH2BodyError;
use super::handshake_with_clock;
use super::state::{DriverExit, H2Control, MetricsAttachOutcome, TerminalErrorUpdate};
use super::upgrade::H2UpgradeIo;

pub use super::{H2Connection, H2SendOutcome};
pub mod body {
    pub use super::super::body::*;
}
pub mod error {
    use crate::error::AioductError;
    use crate::h2_proto::frame::Reason;

    pub use super::super::error::*;

    pub fn protocol_error(reason: Reason, message: &str) -> AioductError {
        super::super::error::protocol_error(reason, message)
    }

    pub fn remote_goaway_error(last_stream_id: u32, error_code: u32) -> AioductError {
        super::super::error::remote_goaway_error(last_stream_id, error_code)
    }

    pub fn preface_timeout_error() -> AioductError {
        super::super::error::preface_timeout_error()
    }
}
pub mod state {
    pub use super::super::state::*;
}
pub mod upgrade {
    pub use super::super::upgrade::*;
}

/// Opaque fuzz wrapper around [`H2Driver`] fixed to [`RuntimeH2Clock`].
pub struct FuzzH2Driver<R, S, B>(H2Driver<RuntimeH2Clock<R>, S, B>)
where
    R: RuntimeCompletion,
    S: PollRead + PollWrite,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError;

impl<R, S, B> Unpin for FuzzH2Driver<R, S, B>
where
    R: RuntimeCompletion,
    S: PollRead + PollWrite,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
}

impl<R, S, B> Future for FuzzH2Driver<R, S, B>
where
    R: RuntimeCompletion,
    S: PollRead + PollWrite,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.get_mut().0).poll(cx)
    }
}

impl<R, S, B> FuzzH2Driver<R, S, B>
where
    R: RuntimeCompletion,
    S: PollRead + PollWrite,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    /// Attach lifecycle metrics observer to the driver.
    pub fn set_metrics(&mut self, metrics: FuzzConnectionMetrics) {
        self.0.set_metrics(metrics.into_arc());
    }

    /// Return whether the driver task has terminated.
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// Return the count of active HTTP/2 streams.
    pub fn active_stream_count(&self) -> usize {
        self.0.active_stream_count()
    }

    /// Return the count of queued requests awaiting stream open.
    pub fn pending_open_count(&self) -> usize {
        self.0.pending_open_count()
    }

    /// Return the count of queued submit requests waiting to be drained.
    pub fn queued_submit_count(&self) -> usize {
        self.0.queued_submit_count()
    }

    /// Return whether a keep-alive sleep timer is currently armed.
    pub fn has_keep_alive_timer(&self) -> bool {
        self.0.has_keep_alive_timer()
    }

    /// Flush the initial client HTTP/2 preface and `SETTINGS` frame.
    pub fn flush_initial_preface(&mut self) -> impl Future<Output = Result<(), AioductError>> + '_ {
        self.0.flush_initial_preface()
    }
}

/// Construct an [`H2Control`] bound to `clock`.
pub fn h2_control_with_clock(
    max_send_buf_size: usize,
    recv_release_batch: u32,
    clock: FuzzMonoClock,
) -> H2Control {
    H2Control::with_clock(max_send_buf_size, recv_release_batch, clock.into_inner())
}

/// Forward `H2Control::attach_metrics_or_take_natural_close`.
pub fn attach_metrics_or_take_natural_close(
    control: &H2Control,
    metrics: FuzzConnectionMetrics,
) -> MetricsAttachOutcome {
    control.attach_metrics_or_take_natural_close(metrics.into_arc())
}

/// Forward `H2Control::terminate_admission` without widening `TerminalErrorUpdate`.
pub fn terminate_admission(
    control: &H2Control,
    error: Option<AioductError>,
    observed_at: MonoTime,
    preface: Option<PrefaceState>,
    connect_protocol: Option<PeerConnectProtocolState>,
) {
    let update = match error {
        Some(err) => TerminalErrorUpdate::Set(err),
        None => TerminalErrorUpdate::Keep,
    };
    control.terminate_admission(update, observed_at, preface, connect_protocol);
}

/// Forward `H2Control::finish_driver`.
pub fn finish_driver(
    control: &H2Control,
    error: Option<AioductError>,
    observed_at: MonoTime,
    exit: DriverExit,
) -> (Option<FuzzConnectionMetrics>, Option<AioductError>) {
    let (metrics, final_err) = control.finish_driver(error, observed_at, exit);
    (metrics.map(FuzzConnectionMetrics::from_arc), final_err)
}

/// Construct an HTTP/2 client handle and driver using `RuntimeH2Clock<R>`.
pub fn handshake_with_runtime_clock<R, S, B>(
    io: S,
    local: LocalSettings,
) -> (H2Connection<B>, FuzzH2Driver<R, S, B>)
where
    R: RuntimeCompletion,
    S: PollRead + PollWrite,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    let (conn, driver) = handshake_with_clock::<RuntimeH2Clock<R>, S, B>(io, local);
    (conn, FuzzH2Driver(driver))
}

/// Construct a static `:protocol = websocket` extension value.
pub fn websocket_protocol() -> Protocol {
    Protocol::from_static("websocket")
}

/// Attach a synthetic H2 active-stream permit to `tunnel` and return a probe
/// without exposing `pool::connection::ActiveStreamPermit`.
pub fn attach_fuzz_h2_permit(
    tunnel: &mut H2UpgradeIo,
    control: Arc<H2Control>,
    submitted: bool,
) -> FuzzH2PermitProbe {
    let (permit, probe) = fuzz_h2_permit(control, submitted);
    tunnel.attach_permit(Some(permit));
    probe
}

pub mod shim {
    pub use super::{
        FuzzH2Driver, attach_fuzz_h2_permit, attach_metrics_or_take_natural_close, finish_driver,
        h2_control_with_clock, handshake_with_runtime_clock, terminate_admission,
        websocket_protocol,
    };
}
