//! HTTP upgrade (e.g., WebSocket) support.

mod driver;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod fuzz_harness;
mod local_handoff;
mod managed;
mod observation;

use std::pin::Pin;
use std::task::{Context, Poll};

use crate::mode::{ExecutionMode, SendMode};
use crate::observer::{ChannelDetachReason, ChannelIoOperation};

trait UpgradeIo: hyper::rt::Read + hyper::rt::Write + Unpin + 'static {}
impl<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static> UpgradeIo for T {}

/// The native response exclusively owns the handoff until the caller claims it.
pub(crate) enum PendingUpgrade {
    H1Send(PendingUpgradeSend),
    H1Local(LocalUpgrade, crate::runtime::task_group::CloseOnDrop),
    H2 {
        // Drop the unclaimed HTTP/2 tunnel I/O before releasing its local permit.
        io: crate::h2_transport::H2UpgradeIo,
        permit: Option<crate::pool::ActiveStreamPermit>,
    },
}

/// Bidirectional I/O returned by [`Upgraded::into_inner`], parameterized by
/// [`ExecutionMode`].
///
/// - `RawUpgraded` (default [`SendMode`]) is `Send` and used by poll-based
///   runtimes (`tokio`, `smol`).
/// - `RawUpgraded<LocalMode>` is `!Send` and used by completion-based runtimes
///   (`compio`).
///
/// Buffered bytes are read first. The handle retains the tunnel's transport or
/// stream lease and implements Hyper's `Read` and `Write` traits (plus Tokio's
/// `AsyncRead`/`AsyncWrite` when the `tokio` feature is enabled).
pub struct RawUpgraded<M: ExecutionMode = SendMode> {
    // Field drop order is significant: drop the upgraded I/O before releasing
    // its task-group close guard or pooled H2 active-stream permit.
    pub(super) io: M::UpgradedIo,
    pub(super) close: Option<crate::runtime::task_group::CloseOnDrop>,
    pub(super) _active_stream_permit: Option<crate::pool::ActiveStreamPermit>,
}

/// A bidirectional IO stream from an HTTP upgrade or CONNECT tunnel,
/// parameterized by [`ExecutionMode`].
///
/// - `Upgraded` (default [`SendMode`]) is `Send` and used by poll-based
///   runtimes (`tokio`, `smol`).
/// - `Upgraded<LocalMode>` is `!Send` and used by completion-based runtimes
///   (`compio`).
///
/// Obtained by calling [`Response::upgrade()`](crate::Response::upgrade) after
/// receiving an HTTP/1 upgrade or a successful CONNECT tunnel. Implements
/// Hyper's `Read` and `Write` traits (and Tokio's `AsyncRead`/`AsyncWrite`
/// when the `tokio` feature is enabled) for use with WebSocket libraries.
pub struct Upgraded<M: ExecutionMode = SendMode> {
    // Drop the underlying I/O and leases before detaching channel observation.
    pub(super) inner: RawUpgraded<M>,
    continuation: Option<Box<observation::Channel>>,
}

impl<M: ExecutionMode> Upgraded<M> {
    /// Detach channel observation and continue using the managed I/O handle.
    pub fn into_inner(mut self) -> RawUpgraded<M> {
        if let Some(channel) = &mut self.continuation {
            channel.detach(ChannelDetachReason::IntoInner);
        }
        self.inner
    }
}

impl<M: ExecutionMode> std::fmt::Debug for RawUpgraded<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawUpgraded").finish()
    }
}

impl<M: ExecutionMode> std::fmt::Debug for Upgraded<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upgraded").finish()
    }
}

impl<M: ExecutionMode> hyper::rt::Read for RawUpgraded<M> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<M: ExecutionMode> hyper::rt::Write for RawUpgraded<M> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(feature = "tokio")]
fn poll_tokio_read<T: hyper::rt::Read>(
    io: Pin<&mut T>,
    cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> Poll<std::io::Result<()>> {
    let n = {
        // SAFETY: Hyper reborrows only the unfilled tail and preserves initialized bytes.
        let unfilled = unsafe { buf.unfilled_mut() };
        let mut hbuf = hyper::rt::ReadBuf::uninit(unfilled);
        match io.poll_read(cx, hbuf.unfilled()) {
            Poll::Ready(Ok(())) => hbuf.filled().len(),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    };
    // SAFETY: Hyper initialized and filled exactly `n` bytes in the borrowed Tokio tail.
    unsafe { buf.assume_init(n) };
    buf.advance(n);
    Poll::Ready(Ok(()))
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncRead for RawUpgraded<M> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        poll_tokio_read(self, cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncWrite for RawUpgraded<M> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(self, cx)
    }
}

impl<M: ExecutionMode> hyper::rt::Read for Upgraded<M> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.continuation.is_none() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let available = buf.remaining();
        let result = {
            // SAFETY: the child cursor borrows the caller's unfilled memory without
            // de-initializing bytes; only a successful read's filled extent is committed.
            let mut child = hyper::rt::ReadBuf::uninit(unsafe { buf.as_mut() });
            match Pin::new(&mut self.inner).poll_read(cx, child.unfilled()) {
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
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Read,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<M: ExecutionMode> hyper::rt::Write for Upgraded<M> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(accepted)) => {
                if let Some(channel) = &mut self.continuation {
                    channel.written(accepted);
                }
                Poll::Ready(Ok(accepted))
            }
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Write,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Flush,
                error,
            )),
            result => result,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                if let Some(channel) = &mut self.continuation {
                    channel.shutdown();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Shutdown,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncRead for Upgraded<M> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        poll_tokio_read(self, cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncWrite for Upgraded<M> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(self, cx)
    }
}

pub(crate) use driver::{
    LocalBufferedIo, LocalIo, PendingUpgradeSend, SendIo, on_upgrade, on_upgrade_local,
};
pub(crate) use local_handoff::{LocalH1Handoff, LocalUpgrade};
pub(crate) use observation::{HandoffMetadata, HandoffRequest};
