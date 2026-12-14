use std::task::Poll;

use super::PendingUpgrade;

use super::observation::{Handoff, HandoffMetadata, LocalChannel, io_error};
use crate::error::AioductError;
use crate::observer::ChannelIoOperation;

// ── UpgradedLocal — !Send upgrade path for compio ──────────────────────────────

/// A bidirectional IO stream from an HTTP upgrade on the Local (!Send) path.
///
/// Equivalent to [`super::UpgradedSend`] but for the Local/compio runtime. Obtained by
/// calling `upgrade()` on a `Response<ResponseBodyLocal>`.
pub struct UpgradedLocal {
    io: Box<dyn super::UpgradeIo>,
    pub(super) close: Option<crate::runtime::task_group::CloseOnDrop>,
    read_buf: bytes::Bytes,
    read_buf_pos: usize,
    _active_stream_permit: Option<crate::pool::ActiveStreamPermit>,
    continuation: Option<Box<LocalChannel>>,
}

impl UpgradedLocal {
    pub(crate) fn new<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: bytes::Bytes,
    ) -> Self {
        Self {
            io: Box::new(io),
            close: None,
            read_buf,
            read_buf_pos: 0,
            _active_stream_permit: None,
            continuation: None,
        }
    }
}

impl hyper::rt::Read for UpgradedLocal {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_buf_pos < self.read_buf.len() {
            let remaining = &self.read_buf[self.read_buf_pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.read_buf_pos += to_copy;
            if let Some(channel) = &mut self.continuation {
                channel.read(buf.remaining() + to_copy, to_copy);
            }
            return Poll::Ready(Ok(()));
        }
        if self.continuation.is_none() {
            return std::pin::Pin::new(&mut *self.io).poll_read(cx, buf);
        }
        let available = buf.remaining();
        // SAFETY: Hyper preserves initialization when reborrowing the unfilled tail.
        let result = unsafe {
            let mut child = hyper::rt::ReadBuf::uninit(buf.as_mut());
            match std::pin::Pin::new(&mut *self.io).poll_read(cx, child.unfilled()) {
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

impl hyper::rt::Write for UpgradedLocal {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut *self.io).poll_write(cx, buf) {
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
        match std::pin::Pin::new(&mut *self.io).poll_flush(cx) {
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
        match std::pin::Pin::new(&mut *self.io).poll_shutdown(cx) {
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

impl std::fmt::Debug for UpgradedLocal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradedLocal").finish()
    }
}

pub(crate) async fn on_upgrade_local(
    response: &mut http::Response<crate::body::ResponseBodyLocal>,
    pending: Option<PendingUpgrade>,
) -> Result<UpgradedLocal, AioductError> {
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
        Some(PendingUpgrade::H1Local(pending, close)) => pending.claim(close).await,
        Some(PendingUpgrade::H1Send(pending)) => pending
            .claim()
            .await
            .map(|io| UpgradedLocal::new(io, bytes::Bytes::new())),
        Some(PendingUpgrade::H2 { upgrade, permit }) => upgrade
            .await
            .map(|io| {
                let mut tunnel = UpgradedLocal::new(io, bytes::Bytes::new());
                tunnel._active_stream_permit = permit;
                tunnel
            })
            .map_err(|error| AioductError::Other(Box::new(error))),
        None if response
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .is_some() =>
        {
            hyper::upgrade::on(&mut *response)
                .await
                .map(|io| UpgradedLocal::new(io, bytes::Bytes::new()))
                .map_err(|error| AioductError::Other(Box::new(error)))
        }
        None => Err(AioductError::Other("no upgrade handle available".into())),
    };
    let mut upgraded = match result {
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

    // The HTTP body observation ends at a successful protocol handoff. Any
    // subsequent read/write lifecycle belongs to the upgraded channel.
    if let Some(handoff) = &mut handoff {
        handoff.resolved();
    }
    response.body_mut().finish_handoff();
    upgraded.continuation = handoff.and_then(Handoff::succeeded);
    Ok(upgraded)
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::pin::Pin;

    struct MockIo {
        read_data: Vec<u8>,
        written: Vec<u8>,
    }

    impl MockIo {
        fn new(read_data: &[u8]) -> Self {
            Self {
                read_data: read_data.to_vec(),
                written: Vec::new(),
            }
        }
    }

    impl hyper::rt::Read for MockIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.read_data.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let to_copy = self.read_data.len().min(buf.remaining());
            let data: Vec<u8> = self.read_data.drain(..to_copy).collect();
            buf.put_slice(&data);
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for MockIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for MockIo {}

    #[tokio::test]
    async fn upgraded_local_drains_read_buf_first() {
        let buffered = bytes::Bytes::from_static(b"buffered-");
        let io = MockIo::new(b"stream");
        let mut upgraded = UpgradedLocal::new(io, buffered);

        let mut out = [0u8; 64];
        let mut total = 0;

        let n = poll_fn(|cx| {
            let mut hbuf = hyper::rt::ReadBuf::new(&mut out[total..]);
            match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(hbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();
        total += n;

        let n = poll_fn(|cx| {
            let mut hbuf = hyper::rt::ReadBuf::new(&mut out[total..]);
            match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(hbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();
        total += n;

        assert_eq!(&out[..total], b"buffered-stream");
    }

    #[tokio::test]
    async fn upgraded_local_write_delegates() {
        let io = MockIo::new(b"");
        let mut upgraded = UpgradedLocal::new(io, bytes::Bytes::new());

        let n = poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut upgraded), cx, b"hello"))
            .await
            .unwrap();
        assert_eq!(n, 5);
    }

    #[test]
    fn upgraded_local_debug() {
        let io = MockIo::new(b"");
        let upgraded = UpgradedLocal::new(io, bytes::Bytes::new());
        let dbg = format!("{upgraded:?}");
        assert!(dbg.contains("UpgradedLocal"));
    }
}
