#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::io;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_channel::oneshot;

use crate::client::DynIoLocal;
use crate::error::AioductError;
use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, total_io_slice_len,
    validate_read_status, validate_write_len,
};
use crate::mode::{
    ExecutionMode, LocalMode, SendMode,
    sealed::{LocalUpgradeIo, SendUpgradeIo},
};
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimePoll;
use crate::runtime::hyper_io::HyperUpgradedIo;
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
    // TODO(#810): Replace `HyperUpgradedIo` variants once native `h1_transport`
    // replaces `hyper::client::conn::http1` and `hyper::upgrade`.
    Managed(ManagedIo<HyperUpgradedIo>),
    Hyper(HyperUpgradedIo),
    H2(crate::h2_transport::H2UpgradeIo),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3UpgradeIo),
}

impl PollRead for SendIo {
    #[inline]
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        match &mut self.0 {
            SendIoInner::Managed(io) => io.poll_read(cx, buf),
            SendIoInner::Hyper(io) => io.poll_read(cx, buf),
            SendIoInner::H2(io) => io.poll_read(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.poll_read(cx, buf),
        }
    }
}

impl PollWrite for SendIo {
    #[inline]
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            SendIoInner::Managed(io) => io.poll_write(cx, buf),
            SendIoInner::Hyper(io) => io.poll_write(cx, buf),
            SendIoInner::H2(io) => io.poll_write(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            SendIoInner::Managed(io) => io.poll_flush(cx),
            SendIoInner::Hyper(io) => io.poll_flush(cx),
            SendIoInner::H2(io) => io.poll_flush(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            SendIoInner::Managed(io) => io.poll_shutdown(cx),
            SendIoInner::Hyper(io) => io.poll_shutdown(cx),
            SendIoInner::H2(io) => io.poll_shutdown(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.poll_shutdown(cx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match &self.0 {
            SendIoInner::Managed(io) => io.is_write_vectored(),
            SendIoInner::Hyper(io) => io.is_write_vectored(),
            SendIoInner::H2(io) => io.is_write_vectored(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.is_write_vectored(),
        }
    }

    #[inline]
    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            SendIoInner::Managed(io) => io.poll_write_vectored(cx, bufs),
            SendIoInner::Hyper(io) => io.poll_write_vectored(cx, bufs),
            SendIoInner::H2(io) => io.poll_write_vectored(cx, bufs),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            SendIoInner::H3(io) => io.poll_write_vectored(cx, bufs),
        }
    }
}

impl RawUpgraded<SendMode> {
    fn from_hyper(io: hyper::upgrade::Upgraded) -> Self {
        Self {
            io: SendUpgradeIo(SendIo(SendIoInner::Hyper(HyperUpgradedIo::new(io)))),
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
    ready: oneshot::Receiver<Result<ManagedIo<HyperUpgradedIo>, hyper::Error>>,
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
                    let (io, owner) = ManagedIo::new(HyperUpgradedIo::new(upgraded));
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
        ready: oneshot::Receiver<Result<ManagedIo<HyperUpgradedIo>, hyper::Error>>,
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

// TODO(#810): Remove this conversion once native `h1_transport` replaces
// `hyper::upgrade::Upgraded` and `hyper` is removed from production dependencies.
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
    pub(super) fn new<T: PollRead + PollWrite + Unpin + 'static>(io: T, read_buf: Bytes) -> Self {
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

impl PollRead for LocalBufferedIo {
    #[inline]
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        if !self.read_buf.is_empty() {
            let to_copy = self.read_buf.len().min(buf.len());
            buf[..to_copy].copy_from_slice(&self.read_buf[..to_copy]);
            if to_copy == self.read_buf.len() {
                self.read_buf = Bytes::new();
            } else {
                Buf::advance(&mut self.read_buf, to_copy);
            }
            return Poll::Ready(Ok(ReadStatus::Bytes(to_copy)));
        }
        let cap = buf.len();
        match self.io.poll_read(cx, buf) {
            Poll::Ready(Ok(status)) => Poll::Ready(validate_read_status(status, cap)),
            other => other,
        }
    }
}

impl PollWrite for LocalBufferedIo {
    #[inline]
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.io.poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            other => other,
        }
    }

    #[inline]
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_shutdown(cx)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    #[inline]
    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match self.io.poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            other => other,
        }
    }
}

pub(crate) struct LocalIo(LocalIoInner);

enum LocalIoInner {
    Managed(ManagedIo<LocalBufferedIo>),
    // TODO(#810): Remove once native `h1_transport` replaces `hyper::upgrade`.
    Hyper(HyperUpgradedIo),
    Buffered(LocalBufferedIo),
    H2(crate::h2_transport::H2UpgradeIo),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3UpgradeIo),
}

impl PollRead for LocalIo {
    #[inline]
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        match &mut self.0 {
            LocalIoInner::Managed(io) => io.poll_read(cx, buf),
            LocalIoInner::Hyper(io) => io.poll_read(cx, buf),
            LocalIoInner::Buffered(io) => io.poll_read(cx, buf),
            LocalIoInner::H2(io) => io.poll_read(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.poll_read(cx, buf),
        }
    }
}

impl PollWrite for LocalIo {
    #[inline]
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            LocalIoInner::Managed(io) => io.poll_write(cx, buf),
            LocalIoInner::Hyper(io) => io.poll_write(cx, buf),
            LocalIoInner::Buffered(io) => io.poll_write(cx, buf),
            LocalIoInner::H2(io) => io.poll_write(cx, buf),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            LocalIoInner::Managed(io) => io.poll_flush(cx),
            LocalIoInner::Hyper(io) => io.poll_flush(cx),
            LocalIoInner::Buffered(io) => io.poll_flush(cx),
            LocalIoInner::H2(io) => io.poll_flush(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            LocalIoInner::Managed(io) => io.poll_shutdown(cx),
            LocalIoInner::Hyper(io) => io.poll_shutdown(cx),
            LocalIoInner::Buffered(io) => io.poll_shutdown(cx),
            LocalIoInner::H2(io) => io.poll_shutdown(cx),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.poll_shutdown(cx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match &self.0 {
            LocalIoInner::Managed(io) => io.is_write_vectored(),
            LocalIoInner::Hyper(io) => io.is_write_vectored(),
            LocalIoInner::Buffered(io) => io.is_write_vectored(),
            LocalIoInner::H2(io) => io.is_write_vectored(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.is_write_vectored(),
        }
    }

    #[inline]
    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            LocalIoInner::Managed(io) => io.poll_write_vectored(cx, bufs),
            LocalIoInner::Hyper(io) => io.poll_write_vectored(cx, bufs),
            LocalIoInner::Buffered(io) => io.poll_write_vectored(cx, bufs),
            LocalIoInner::H2(io) => io.poll_write_vectored(cx, bufs),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            LocalIoInner::H3(io) => io.poll_write_vectored(cx, bufs),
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
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Hyper(HyperUpgradedIo::new(io)))),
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

    pub(super) fn new<T: PollRead + PollWrite + Unpin + 'static>(io: T, read_buf: Bytes) -> Self {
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
    fn new_local<T: PollRead + PollWrite + Unpin + 'static>(io: T, read_buf: Bytes) -> Self {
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
