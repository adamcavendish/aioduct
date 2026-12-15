use std::pin::Pin;
use std::task::{Context, Poll};

use futures_channel::oneshot;

use super::managed::{ManagedIo, closed};
use super::observation::{Handoff, HandoffMetadata};
use super::{PendingUpgrade, RawUpgraded, Upgraded};
use crate::error::AioductError;
use crate::mode::{
    SendMode,
    sealed::{SendChannelSlot, SendUpgradeIo},
};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::{CloseOnDrop, TaskGroup};

pub(crate) struct SendIo(SendIoInner);

enum SendIoInner {
    Managed(ManagedIo<hyper::upgrade::Upgraded>),
    Hyper(hyper::upgrade::Upgraded),
}

impl hyper::rt::Read for SendIo {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_read(cx, buf),
            SendIoInner::Hyper(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for SendIo {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_write(cx, buf),
            SendIoInner::Hyper(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_flush(cx),
            SendIoInner::Hyper(io) => Pin::new(io).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            SendIoInner::Managed(io) => Pin::new(io).poll_shutdown(cx),
            SendIoInner::Hyper(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

impl RawUpgraded<SendMode> {
    fn from_hyper(
        io: hyper::upgrade::Upgraded,
        permit: Option<crate::pool::ActiveStreamPermit>,
    ) -> Self {
        Self {
            io: SendUpgradeIo(SendIo(SendIoInner::Hyper(io))),
            close: None,
            _active_stream_permit: permit,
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

    pub(super) async fn claim(self) -> Result<RawUpgraded<SendMode>, AioductError> {
        let io = self.ready.await.map_err(|_| closed())??;
        if self.close.is_closing() {
            return Err(closed().into());
        }
        Ok(RawUpgraded {
            io: SendUpgradeIo(SendIo(SendIoInner::Managed(io))),
            close: Some(self.close),
            _active_stream_permit: None,
        })
    }

    #[cfg(test)]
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
            inner: RawUpgraded::from_hyper(inner, None),
            continuation: SendChannelSlot(None),
        }
    }
}

impl From<hyper::upgrade::Upgraded> for Upgraded<SendMode> {
    fn from(inner: hyper::upgrade::Upgraded) -> Self {
        Self::new(inner)
    }
}

//= references/rfc/rfc9110.txt#section-15.2.2
//# The 101 (Switching Protocols) status code indicates that the server
//# understands and is willing to comply with the client's request, via
//# the Upgrade header field (Section 7.8), for a change in the
//# application protocol being used on this connection.  The server MUST
//# generate an Upgrade header field in the response that indicates which
//# protocol(s) will be in effect after this response.
pub(crate) async fn on_upgrade(
    response: &mut http::Response<crate::response::ResponseBody>,
    pending: Option<PendingUpgrade>,
) -> Result<Upgraded, AioductError> {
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
    Ok(Upgraded {
        inner: upgraded,
        continuation: SendChannelSlot(continuation),
    })
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::runtime::tokio_rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn upgraded_from_handshake() -> (Upgraded, tokio::io::DuplexStream) {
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
        (Upgraded::new(hyper_upgraded), server)
    }

    #[tokio::test]
    async fn debug_format() {
        let (upgraded, _server) = upgraded_from_handshake().await;
        let dbg = format!("{upgraded:?}");
        assert!(dbg.contains("Upgraded"));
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
