#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_channel::oneshot;

use crate::client::DynIoLocal;
use crate::error::AioductError;
use crate::mode::{
    ExecutionMode, LocalMode, SendMode,
    sealed::{LocalUpgradeIo, SendUpgradeIo},
};
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::{CloseOnDrop, TaskGroup};

use super::managed::{ManagedIo, closed};
use super::observation::{Handoff, HandoffMetadata};
use super::{PendingUpgrade, RawUpgraded, Upgraded};

fn start_upgrade_handoff<M: ExecutionMode>(
    response: &mut http::Response<ResponseBody<M>>,
) -> Option<Handoff> {
    response
        .extensions_mut()
        .remove::<HandoffMetadata>()
        .and_then(|metadata| {
            response
                .body()
                .channel_receiver()
                .map(|rx| Handoff::start(rx, metadata))
        })
}

//= references/rfc/rfc9110.txt#section-15.2.2
//# The 101 (Switching Protocols) status code indicates that the server
//# understands and is willing to comply with the client's request, via
//# the Upgrade header field (Section 7.8), for a change in the
//# application protocol being used on this connection.  The server MUST
//# generate an Upgrade header field in the response that indicates which
//# protocol(s) will be in effect after this response.
fn finish_upgrade_handoff<M: ExecutionMode>(
    response: &mut http::Response<ResponseBody<M>>,
    mut handoff: Option<Handoff>,
    result: Result<RawUpgraded<M>, AioductError>,
) -> Result<Upgraded<M>, AioductError> {
    let upgraded = match result {
        Ok(upgraded) => upgraded,
        Err(error) => {
            if let Some(handoff) = &mut handoff {
                handoff.resolved();
            }
            response.body().finish_error(&error);
            if let Some(handoff) = &mut handoff {
                handoff.failed(&error);
            }
            return Err(error);
        }
    };
    // HTTP body observation ends at a successful protocol handoff; any
    // subsequent read/write lifecycle belongs to the upgraded channel.
    if let Some(handoff) = &mut handoff {
        handoff.resolved();
    }
    response.body_mut().finish_handoff();
    let continuation = handoff.and_then(Handoff::succeeded);
    Ok(Upgraded {
        inner: upgraded,
        continuation,
    })
}

// ── SendMode (RuntimePoll) ───────────────────────────────────────────────────

pub(crate) struct SendIo(SendIoInner);

enum SendIoInner {
    Managed(ManagedIo<hyper::upgrade::Upgraded>),
    Hyper(hyper::upgrade::Upgraded),
    H2(crate::h2_transport::H2UpgradeIo),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3UpgradeIo),
}

impl hyper::rt::Read for SendIo {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_read(cx, buf),
            SendIoInner::Hyper(io) => Pin::new(io).poll_read(cx, buf),
            SendIoInner::H2(io) => Pin::new(io).poll_read(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for SendIo {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_write(cx, buf),
            SendIoInner::Hyper(io) => Pin::new(io).poll_write(cx, buf),
            SendIoInner::H2(io) => Pin::new(io).poll_write(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_flush(cx),
            SendIoInner::Hyper(io) => Pin::new(io).poll_flush(cx),
            SendIoInner::H2(io) => Pin::new(io).poll_flush(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => Pin::new(io).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_shutdown(cx),
            SendIoInner::Hyper(io) => Pin::new(io).poll_shutdown(cx),
            SendIoInner::H2(io) => Pin::new(io).poll_shutdown(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

impl RawUpgraded<SendMode> {
    fn from_hyper(io: hyper::upgrade::Upgraded) -> Self {
        Self {
            io: SendUpgradeIo(SendIo(SendIoInner::Hyper(io))),
            close: None,
        }
    }

    fn from_h2(io: crate::h2_transport::H2UpgradeIo) -> Self {
        Self {
            io: SendUpgradeIo(SendIo(SendIoInner::H2(io))),
            close: None,
        }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn from_h3(io: crate::h3_transport::H3UpgradeIo) -> Self {
        Self {
            io: SendUpgradeIo(SendIo(SendIoInner::H3(io))),
            close: None,
        }
    }
}

pub(crate) struct PendingUpgradeSend {
    ready: oneshot::Receiver<Result<ManagedIo<hyper::upgrade::Upgraded>, hyper::Error>>,
    close: CloseOnDrop,
}

impl PendingUpgradeSend {
    pub(crate) fn attach<R: RuntimePoll>(response: &mut Response, group: &TaskGroup) {
        let Some(upgrade) = response
            .extensions_mut()
            .remove::<hyper::upgrade::OnUpgrade>()
        else {
            return;
        };
        let (send, recv) = oneshot::channel();
        response.pending_upgrade = Some(Box::new(PendingUpgrade::H1Send(Self {
            ready: recv,
            close: group.close_on_drop(),
        })));
        let task = group.track(async move {
            match upgrade.await {
                Ok(upgraded) => {
                    let (io, owner) = ManagedIo::new(upgraded);
                    if send.send(Ok(io)).is_ok() {
                        owner.await;
                    }
                }
                Err(error) => {
                    let _ = send.send(Err(error));
                }
            }
        });
        if let Some(task) = task {
            R::spawn_send(task);
        }
    }

    async fn claim(self) -> Result<RawUpgraded<SendMode>, AioductError> {
        let io = self.ready.await.map_err(|_| closed())??;
        if self.close.is_closing() {
            return Err(closed().into());
        }
        Ok(RawUpgraded {
            io: SendUpgradeIo(SendIo(SendIoInner::Managed(io))),
            close: Some(self.close),
        })
    }

    #[cfg(any(test, all(feature = "__fuzz", not(target_arch = "wasm32"))))]
    pub(super) fn from_parts_for_test(
        ready: oneshot::Receiver<Result<ManagedIo<hyper::upgrade::Upgraded>, hyper::Error>>,
        close: CloseOnDrop,
    ) -> Self {
        Self { ready, close }
    }
}

impl Upgraded<SendMode> {
    fn new(inner: hyper::upgrade::Upgraded) -> Self {
        Self {
            inner: RawUpgraded::<SendMode>::from_hyper(inner),
            continuation: None,
        }
    }
}

impl From<hyper::upgrade::Upgraded> for Upgraded<SendMode> {
    fn from(inner: hyper::upgrade::Upgraded) -> Self {
        Self::new(inner)
    }
}

pub(crate) async fn on_upgrade(
    response: &mut http::Response<ResponseBody>,
    pending: Option<PendingUpgrade>,
) -> Result<Upgraded, AioductError> {
    let handoff = start_upgrade_handoff(response);
    let result = match pending {
        Some(PendingUpgrade::H1Send(pending)) => pending.claim().await,
        Some(PendingUpgrade::H1Local(..)) => Err(AioductError::Unsupported(
            "HTTP/1 tunnel requires the Local runtime".into(),
        )),
        Some(PendingUpgrade::H2(io)) => Ok(RawUpgraded::<SendMode>::from_h2(io)),
        #[cfg(all(feature = "http3", feature = "rustls"))]
        Some(PendingUpgrade::H3(io)) => Ok(RawUpgraded::<SendMode>::from_h3(io)),
        None => hyper::upgrade::on(&mut *response)
            .await
            .map(RawUpgraded::<SendMode>::from_hyper)
            .map_err(AioductError::from),
    };
    finish_upgrade_handoff(response, handoff, result)
}

// ── LocalMode (RuntimeLocal) ─────────────────────────────────────────────────

pub struct LocalBufferedIo {
    io: DynIoLocal,
    read_buf: Bytes,
}

impl LocalBufferedIo {
    pub(super) fn new<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: Bytes,
    ) -> Self {
        Self {
            io: DynIoLocal::new(io),
            // Drop any empty slice immediately so it never pins a larger HTTP/1 buffer.
            read_buf: if read_buf.is_empty() {
                Bytes::new()
            } else {
                read_buf
            },
        }
    }
}

impl hyper::rt::Read for LocalBufferedIo {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let to_copy = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..to_copy]);
            if to_copy == self.read_buf.len() {
                self.read_buf = Bytes::new();
            } else {
                Buf::advance(&mut self.read_buf, to_copy);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for LocalBufferedIo {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(crate) struct LocalIo(LocalIoInner);

enum LocalIoInner {
    Managed(ManagedIo<LocalBufferedIo>),
    Hyper(hyper::upgrade::Upgraded),
    Buffered(LocalBufferedIo),
    H2(crate::h2_transport::H2UpgradeIo),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3UpgradeIo),
}

impl hyper::rt::Read for LocalIo {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_read(cx, buf),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_read(cx, buf),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_read(cx, buf),
            LocalIoInner::H2(io) => Pin::new(io).poll_read(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for LocalIo {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_write(cx, buf),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_write(cx, buf),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_write(cx, buf),
            LocalIoInner::H2(io) => Pin::new(io).poll_write(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_flush(cx),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_flush(cx),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_flush(cx),
            LocalIoInner::H2(io) => Pin::new(io).poll_flush(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => Pin::new(io).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_shutdown(cx),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_shutdown(cx),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_shutdown(cx),
            LocalIoInner::H2(io) => Pin::new(io).poll_shutdown(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

impl RawUpgraded<LocalMode> {
    pub(super) fn from_managed(io: ManagedIo<LocalBufferedIo>) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Managed(io))),
            close: None,
        }
    }

    fn from_hyper(io: hyper::upgrade::Upgraded) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Hyper(io))),
            close: None,
        }
    }

    fn from_h2(io: crate::h2_transport::H2UpgradeIo) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::H2(io))),
            close: None,
        }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn from_h3(io: crate::h3_transport::H3UpgradeIo) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::H3(io))),
            close: None,
        }
    }

    pub(super) fn new<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: Bytes,
    ) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Buffered(LocalBufferedIo::new(
                io, read_buf,
            )))),
            close: None,
        }
    }
}

#[cfg(test)]
impl Upgraded<LocalMode> {
    fn new_local<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: Bytes,
    ) -> Self {
        Self {
            inner: RawUpgraded::<LocalMode>::new(io, read_buf),
            continuation: None,
        }
    }
}

pub(crate) async fn on_upgrade_local(
    response: &mut http::Response<ResponseBody<LocalMode>>,
    pending: Option<PendingUpgrade>,
) -> Result<Upgraded<LocalMode>, AioductError> {
    let handoff = start_upgrade_handoff(response);
    let result = match pending {
        Some(PendingUpgrade::H1Local(pending, close)) => pending.claim(close).await,
        Some(PendingUpgrade::H1Send(pending)) => pending
            .claim()
            .await
            .map(|io| RawUpgraded::<LocalMode>::new(io, Bytes::new())),
        Some(PendingUpgrade::H2(io)) => Ok(RawUpgraded::<LocalMode>::from_h2(io)),
        #[cfg(all(feature = "http3", feature = "rustls"))]
        Some(PendingUpgrade::H3(io)) => Ok(RawUpgraded::<LocalMode>::from_h3(io)),
        None if response
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .is_some() =>
        {
            hyper::upgrade::on(&mut *response)
                .await
                .map(RawUpgraded::<LocalMode>::from_hyper)
                .map_err(AioductError::from)
        }
        None => Err(AioductError::HttpProtocol(
            crate::HttpProtocolError::UpgradeUnavailable {
                message: "no upgrade handle available".to_owned(),
            },
        )),
    };
    finish_upgrade_handoff(response, handoff, result)
}

#[cfg(test)]
mod tests_send;

#[cfg(test)]
mod tests_local;
