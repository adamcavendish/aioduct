//! Thin internal re-export facade for `fuzz_upgrade_and_websocket`.
//!
//! Keeps `upgrade/mod.rs` clean of `allow(missing_docs)` and keeps
//! `PendingUpgrade`, `RawUpgraded`, `Upgraded`, `BodyObserver`, `TaskGroup`,
//! `CloseOnDrop`, `ActiveStreamPermit`, `oneshot`, and `h2_transport`
//! encapsulated behind compact helpers.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_channel::oneshot;
use http::{StatusCode, Uri, Version};
use http_body::Body;

use crate::body::{BodyEnd, BodyObserver};
use crate::error::AioductError;
use crate::h2_proto::settings::LocalSettings;
use crate::h2_transport::{FnNowH2Clock, H2Connection, H2UpgradeIo, handshake_with_clock_instance};
use crate::http2::Protocol;
use crate::io::{PollRead, PollWrite};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    ChannelIoEvent, Interest, RequestInfo, RequestObservationHandle, ResponseChannelHandoffEvent,
    ResponseInfo, ResponseSource,
};
use crate::pool::fuzz_shim::FuzzActiveStreamPermit;
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimePoll;
use crate::runtime::fuzz_shim::{FuzzCloseOnDrop, FuzzTaskGroup};
use crate::runtime::hyper_io::{HyperIo, HyperUpgradedIo};

use super::driver::PendingUpgradeSend;
use super::{PendingUpgrade, RawUpgraded, Upgraded};

pub use super::driver::LocalBufferedIo;
pub use super::local_handoff::{LocalH1Handoff, LocalUpgrade, active_claims_for_fuzz};
pub use super::managed::ManagedIo;
pub use super::observation::{Channel, Handoff, HandoffMetadata, HandoffRequest, io_error};

/// Narrow fuzz observer trait bridged into crate-private [`BodyObserver`].
pub trait FuzzChannelObserver: Send + Sync + 'static {
    fn sse_interest(&self) -> Interest;
    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>);
    fn on_channel_io(&self, event: &ChannelIoEvent<'_>);
}

struct ObserverBridge<T>(T);

impl<T: FuzzChannelObserver> BodyObserver for ObserverBridge<T> {
    fn on_body_end(&self, _: BodyEnd) {}
    fn sse_interest(&self) -> Interest {
        self.0.sse_interest()
    }
    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        self.0.on_response_channel_handoff(event);
    }
    fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
        self.0.on_channel_io(event);
    }
}

/// Start a [`Handoff`] backed by a [`FuzzChannelObserver`].
pub fn handoff_start<T: FuzzChannelObserver>(observer: T, metadata: HandoffMetadata) -> Handoff {
    let receiver: Arc<dyn BodyObserver> = Arc::new(ObserverBridge(observer));
    Handoff::start(receiver, metadata)
}

/// Construct a test [`Channel`] backed by a [`FuzzChannelObserver`].
pub fn channel_new_for_test<T: FuzzChannelObserver>(observer: T) -> Channel {
    let receiver: Arc<dyn BodyObserver> = Arc::new(ObserverBridge(observer));
    Channel::new_for_test(&receiver)
}

/// Opaque wrapper around `oneshot::Sender` for `PendingUpgradeSend::from_parts_for_test`.
pub struct FuzzUpgradeSender(
    #[allow(dead_code)] oneshot::Sender<Result<ManagedIo<HyperUpgradedIo>, hyper::Error>>,
);

/// Opaque wrapper around crate-private [`PendingUpgrade`].
pub struct FuzzPendingUpgrade(PendingUpgrade);

impl FuzzPendingUpgrade {
    pub fn h1_local(upgrade: LocalUpgrade, close: FuzzCloseOnDrop) -> Self {
        Self(PendingUpgrade::H1Local(upgrade, close.into_inner()))
    }

    pub fn h1_send_from_parts(close: FuzzCloseOnDrop) -> (Self, FuzzUpgradeSender) {
        let (tx, rx) = oneshot::channel();
        let pending = PendingUpgradeSend::from_parts_for_test(rx, close.into_inner());
        (Self(PendingUpgrade::H1Send(pending)), FuzzUpgradeSender(tx))
    }

    pub fn h2(mut io: H2UpgradeIo, permit: Option<FuzzActiveStreamPermit>) -> Self {
        io.attach_permit(permit.map(FuzzActiveStreamPermit::into_inner));
        Self(PendingUpgrade::H2(io))
    }
}

/// Construct an observed empty response carrying optional metadata, pending upgrade,
/// and hyper `OnUpgrade` extension without exposing `Response::from_boxed`.
pub fn make_observed_response<M, B, O>(
    obs: &O,
    status: StatusCode,
    version: Version,
    empty_body: impl Fn() -> B,
    metadata: Option<HandoffMetadata>,
    pending: Option<FuzzPendingUpgrade>,
    on_upgrade_ext: Option<hyper::upgrade::OnUpgrade>,
) -> Response<ResponseBody<M>>
where
    M: ExecutionMode,
    B: Body<Data = Bytes, Error = AioductError> + Send + 'static,
    O: crate::observer::Observer,
{
    let Ok(mut inner) = http::Response::builder()
        .status(status)
        .body(M::box_send_body(empty_body()))
    else {
        return Response::from_boxed(
            http::Response::new(M::box_send_body(empty_body())),
            Uri::from_static("http://localhost/"),
        );
    };
    if let Some(meta) = metadata {
        inner.extensions_mut().insert(meta);
    }
    if let Some(upg) = on_upgrade_ext {
        inner.extensions_mut().insert(upg);
    }
    let uri = Uri::from_static("http://localhost/ws");
    let mut resp = Response::<ResponseBody<M>>::from_boxed(inner, uri.clone());
    resp.pending_upgrade = pending.map(|p| Box::new(p.0));
    let method = http::Method::GET;
    if let Some(mut handle) = RequestObservationHandle::new(
        obs,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        None,
    ) {
        handle.observe_headers(ResponseInfo {
            status,
            version: Some(version),
            source: ResponseSource::Transport,
        });
        handle.attach_to_response(&mut resp, true);
    }
    resp
}

pub fn local_buffered_io_new<T: PollRead + PollWrite + Unpin + 'static>(
    io: T,
    read_buf: Bytes,
) -> LocalBufferedIo {
    LocalBufferedIo::new(io, read_buf)
}

pub fn raw_upgraded_from_managed(io: ManagedIo<LocalBufferedIo>) -> RawUpgraded<LocalMode> {
    RawUpgraded::<LocalMode>::from_managed(io)
}

pub fn raw_upgraded_local_new<T: PollRead + PollWrite + Unpin + 'static>(
    io: T,
    read_buf: Bytes,
    close: Option<FuzzCloseOnDrop>,
) -> RawUpgraded<LocalMode> {
    let mut raw = RawUpgraded::<LocalMode>::new(io, read_buf);
    raw.close = close.map(FuzzCloseOnDrop::into_inner);
    raw
}

// TODO(#810): Remove once native `h1_transport` replaces `hyper::client::conn::http1`.
pub fn hyper_io_new<T>(io: T) -> HyperIo<T> {
    HyperIo::new(io)
}

pub fn upgraded_from_parts<M: ExecutionMode>(
    inner: RawUpgraded<M>,
    continuation: Option<Box<Channel>>,
) -> Upgraded<M> {
    Upgraded {
        inner,
        continuation,
    }
}

pub fn attach_pending_upgrade_send<R: RuntimePoll>(
    response: &mut Response<ResponseBody<SendMode>>,
    group: &FuzzTaskGroup,
) {
    PendingUpgradeSend::attach::<R>(response, group.inner());
}

pub async fn local_upgrade_claim(
    upgrade: LocalUpgrade,
    close: FuzzCloseOnDrop,
) -> Result<RawUpgraded<LocalMode>, AioductError> {
    upgrade.claim(close.into_inner()).await
}

pub fn protocol_from_static(value: &'static str) -> Protocol {
    Protocol::from_static(value)
}

pub fn error_from_io_ref(err: &std::io::Error) -> AioductError {
    AioductError::from_io_ref(err)
}

pub fn h2_handshake_with_fn_now<S, B>(
    now: fn() -> crate::core::time::MonoTime,
    io: S,
    local: LocalSettings,
) -> (H2Connection<B>, Pin<Box<dyn Future<Output = ()> + 'static>>)
where
    S: PollRead + PollWrite + Unpin + 'static,
    B: Body + Unpin + 'static,
    B::Data: bytes::Buf,
    B::Error: crate::h2_transport::error::IntoH2BodyError,
{
    let (conn, driver) = handshake_with_clock_instance(FnNowH2Clock::new(now), io, local);
    (conn, Box::pin(driver))
}
