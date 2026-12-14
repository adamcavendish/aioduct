use std::pin::Pin;
use std::task::Poll;

use super::PendingUpgrade;
use super::managed::{ManagedIo, closed};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::{CloseOnDrop, TaskGroup};
use futures_channel::oneshot;

use super::observation::{Handoff, HandoffMetadata, SendChannel, io_error};
use crate::error::AioductError;
use crate::observer::{ChannelDetachReason, ChannelIoOperation};

/// A bidirectional IO stream from an HTTP upgrade on a `Send` runtime.
///
/// Obtained by calling [`Response::upgrade()`](crate::Response::upgrade) after
/// receiving an HTTP/1 upgrade or a successful CONNECT tunnel. Implements
/// Hyper's `Read` and `Write` traits for use with WebSocket libraries.
pub struct UpgradedSend {
    inner: RawUpgraded,
    continuation: Option<Box<SendChannel>>,
}

/// Bidirectional I/O returned by [`UpgradedSend::into_inner`]. Buffered bytes
/// are read first. The handle retains the tunnel's transport or stream lease.
pub struct RawUpgraded {
    io: SendIo,
    _close: Option<CloseOnDrop>,
    _active_stream_permit: Option<crate::pool::ActiveStreamPermit>,
}

impl RawUpgraded {
    fn from_hyper(
        io: hyper::upgrade::Upgraded,
        permit: Option<crate::pool::ActiveStreamPermit>,
    ) -> Self {
        Self {
            io: SendIo::Hyper(io),
            _close: None,
            _active_stream_permit: permit,
        }
    }
}

enum SendIo {
    Managed(ManagedIo<hyper::upgrade::Upgraded>),
    Hyper(hyper::upgrade::Upgraded),
}

impl SendIo {
    fn pinned(&mut self) -> Pin<&mut dyn super::UpgradeIo> {
        match self {
            Self::Managed(io) => Pin::new(io),
            Self::Hyper(io) => Pin::new(io),
        }
    }
}

pub(crate) struct PendingUpgradeSend {
    ready: oneshot::Receiver<Result<ManagedIo<hyper::upgrade::Upgraded>, hyper::Error>>,
    close: CloseOnDrop,
}

impl PendingUpgradeSend {
    pub(crate) fn attach<R: RuntimePoll>(response: &mut crate::Response, group: &TaskGroup) {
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

    pub(super) async fn claim(self) -> Result<RawUpgraded, AioductError> {
        let io = self.ready.await.map_err(|_| closed())??;
        if self.close.is_closing() {
            return Err(closed().into());
        }
        Ok(RawUpgraded {
            io: SendIo::Managed(io),
            _close: Some(self.close),
            _active_stream_permit: None,
        })
    }
}

impl hyper::rt::Read for RawUpgraded {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.io.pinned().poll_read(cx, buf)
    }
}

impl hyper::rt::Write for RawUpgraded {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.io.pinned().poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.io.pinned().poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.io.pinned().poll_shutdown(cx)
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for RawUpgraded {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // SAFETY: Hyper reborrows only the unfilled tail and preserves initialized bytes.
        let n = unsafe {
            let mut hbuf = hyper::rt::ReadBuf::uninit(buf.unfilled_mut());
            match hyper::rt::Read::poll_read(std::pin::Pin::new(&mut *self), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => hbuf.filled().len(),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: Hyper filled exactly n bytes in the borrowed Tokio tail.
        unsafe { buf.assume_init(n) };
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for RawUpgraded {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(std::pin::Pin::new(&mut *self), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut *self), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut *self), cx)
    }
}

impl UpgradedSend {
    pub(crate) fn new(inner: hyper::upgrade::Upgraded) -> Self {
        Self {
            inner: RawUpgraded::from_hyper(inner, None),
            continuation: None,
        }
    }

    /// Detach channel observation and continue using the managed I/O handle.
    pub fn into_inner(mut self) -> RawUpgraded {
        if let Some(channel) = &mut self.continuation {
            channel.detach(ChannelDetachReason::IntoInner);
        }
        self.inner
    }
}

impl From<hyper::upgrade::Upgraded> for UpgradedSend {
    fn from(inner: hyper::upgrade::Upgraded) -> Self {
        Self::new(inner)
    }
}

impl hyper::rt::Read for UpgradedSend {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.continuation.is_none() {
            return std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let available = buf.remaining();
        // SAFETY: the child cursor borrows the caller's unfilled memory. Only a
        // successful read's initialized extent is committed to its parent.
        let result = unsafe {
            let mut child = hyper::rt::ReadBuf::uninit(buf.as_mut());
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, child.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(child.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        };
        match result {
            Poll::Ready(Ok(delivered)) => {
                // SAFETY: delivered is the filled length of this cursor's child buffer.
                unsafe {
                    buf.advance(delivered);
                }
                if let Some(channel) = &mut self.continuation {
                    channel.read(available, delivered);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(io_error(
                &self.continuation,
                ChannelIoOperation::Read,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl hyper::rt::Write for UpgradedSend {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(accepted)) => {
                if let Some(channel) = &mut self.continuation {
                    channel.written(accepted);
                }
                Poll::Ready(Ok(accepted))
            }
            Poll::Ready(Err(error)) => Poll::Ready(io_error(
                &self.continuation,
                ChannelIoOperation::Write,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(io_error(
                &self.continuation,
                ChannelIoOperation::Flush,
                error,
            )),
            result => result,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                if let Some(channel) = &mut self.continuation {
                    channel.shutdown();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(io_error(
                &self.continuation,
                ChannelIoOperation::Shutdown,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl std::fmt::Debug for UpgradedSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradedSend").finish()
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for UpgradedSend {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // SAFETY: Hyper reborrows only the unfilled tail and preserves initialized bytes.
        let n = unsafe {
            let mut hbuf = hyper::rt::ReadBuf::uninit(buf.unfilled_mut());
            match hyper::rt::Read::poll_read(std::pin::Pin::new(&mut *self), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => hbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: Hyper filled exactly n bytes in the borrowed Tokio tail.
        unsafe { buf.assume_init(n) };
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for UpgradedSend {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(std::pin::Pin::new(&mut *self), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut *self), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut *self), cx)
    }
}

pub(crate) async fn on_upgrade(
    response: &mut http::Response<crate::response::ResponseBodySend>,
    pending: Option<PendingUpgrade>,
) -> Result<UpgradedSend, AioductError> {
    let mut handoff = response
        .extensions_mut()
        .remove::<HandoffMetadata>()
        .and_then(|metadata| {
            response
                .body()
                .channel_receiver()
                .map(|receiver| Handoff::start(receiver, metadata))
        });
    let result = match pending {
        Some(PendingUpgrade::H1Send(pending)) => pending.claim().await,
        Some(PendingUpgrade::H1Local(..)) => Err(AioductError::Unsupported(
            "HTTP/1 tunnel requires the Local runtime".into(),
        )),
        Some(PendingUpgrade::H2 { upgrade, permit }) => upgrade
            .await
            .map(|io| RawUpgraded::from_hyper(io, permit))
            .map_err(|source| AioductError::Other(Box::new(source))),
        None => hyper::upgrade::on(&mut *response)
            .await
            .map(|io| RawUpgraded::from_hyper(io, None))
            .map_err(|source| AioductError::Other(Box::new(source))),
    };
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
    // HTTP observation ends at a successful protocol handoff. The upgraded
    // channel has its own independent lifecycle.
    if let Some(handoff) = &mut handoff {
        handoff.resolved();
    }
    response.body_mut().finish_handoff();
    let continuation = handoff.and_then(Handoff::succeeded);
    Ok(UpgradedSend {
        inner: upgraded,
        continuation,
    })
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::runtime::tokio_rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn upgraded_from_handshake() -> (UpgradedSend, tokio::io::DuplexStream) {
        let (client_io, server_io) = tokio::io::duplex(1024);
        let io = TokioIo::new(client_io);

        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
                .await
                .unwrap();

        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        let server_handle = tokio::spawn(async move {
            let mut server = server_io;
            let mut buf = [0u8; 4096];
            let _ = AsyncReadExt::read(&mut server, &mut buf).await;
            let resp =
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\n";
            AsyncWriteExt::write_all(&mut server, resp).await.unwrap();
            server
        });

        let req = http::Request::builder()
            .uri("http://localhost/up")
            .header("connection", "upgrade")
            .header("upgrade", "raw")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

        let hyper_upgraded = hyper::upgrade::on(resp).await.unwrap();
        let server = server_handle.await.unwrap();
        (UpgradedSend::new(hyper_upgraded), server)
    }

    #[tokio::test]
    async fn debug_format() {
        let (upgraded, _server) = upgraded_from_handshake().await;
        let dbg = format!("{upgraded:?}");
        assert!(dbg.contains("UpgradedSend"));
    }

    #[tokio::test]
    async fn async_read_write_round_trip() {
        let (mut upgraded, mut server) = upgraded_from_handshake().await;

        upgraded.write_all(b"ping").await.unwrap();
        upgraded.flush().await.unwrap();

        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        server.write_all(b"pong").await.unwrap();
        server.flush().await.unwrap();

        let mut buf = [0u8; 4];
        upgraded.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[tokio::test]
    async fn shutdown_closes_write_side() {
        let (mut upgraded, mut server) = upgraded_from_handshake().await;
        upgraded.shutdown().await.unwrap();
        let mut buf = [0u8; 1];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn hyper_read_write_round_trip() {
        use std::future::poll_fn;
        use std::pin::Pin;

        let (mut upgraded, mut server) = upgraded_from_handshake().await;

        let data = b"hyper-test";
        let n = poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut upgraded), cx, data))
            .await
            .unwrap();
        assert_eq!(n, data.len());

        poll_fn(|cx| hyper::rt::Write::poll_flush(Pin::new(&mut upgraded), cx))
            .await
            .unwrap();

        let mut buf = [0u8; 10];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, data);

        server.write_all(b"back").await.unwrap();
        server.flush().await.unwrap();

        let mut read_buf = vec![0u8; 4];
        poll_fn(|cx| {
            let mut hbuf = hyper::rt::ReadBuf::new(&mut read_buf);
            match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
                std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(hbuf.filled().len())),
                std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hyper_write_shutdown() {
        use std::future::poll_fn;
        use std::pin::Pin;

        let (mut upgraded, mut server) = upgraded_from_handshake().await;
        poll_fn(|cx| hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), cx))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn tokio_async_read_returns_data_correctly() {
        let (mut upgraded, mut server) = upgraded_from_handshake().await;

        server.write_all(b"test-data").await.unwrap();
        server.flush().await.unwrap();

        let mut buf = vec![0u8; 64];
        let n = upgraded.read(&mut buf).await.unwrap();
        assert!(n > 0, "should read some bytes");
        assert_eq!(&buf[..n], b"test-data");
    }

    #[tokio::test]
    async fn tokio_async_read_eof_after_server_close() {
        let (mut upgraded, server) = upgraded_from_handshake().await;

        drop(server);

        let mut buf = vec![0u8; 64];
        let n = upgraded.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "should get EOF after server closes");
    }
}
