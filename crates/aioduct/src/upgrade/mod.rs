//! HTTP upgrade (e.g., WebSocket) support.

mod driver;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub(crate) mod fuzz_shim;
mod local_handoff;
mod managed;
mod observation;

use std::io;
#[cfg(feature = "tokio")]
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, total_io_slice_len,
    validate_read_status, validate_write_len,
};
use crate::mode::{ExecutionMode, SendMode};
use crate::observer::{ChannelDetachReason, ChannelIoOperation};

/// The native response exclusively owns the handoff until the caller claims it.
pub(crate) enum PendingUpgrade {
    H1Send(PendingUpgradeSend),
    H1Local(LocalUpgrade, crate::runtime::task_group::CloseOnDrop),
    H2(crate::h2_transport::H2UpgradeIo),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3UpgradeIo),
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
/// stream lease and implements [`PollRead`] and [`PollWrite`] (plus Tokio's
/// `AsyncRead`/`AsyncWrite` when the `tokio` feature is enabled).
pub struct RawUpgraded<M: ExecutionMode = SendMode> {
    // Field drop order is significant: drop the upgraded I/O before releasing
    // its task-group close guard.
    pub(super) io: M::UpgradedIo,
    pub(super) close: Option<crate::runtime::task_group::CloseOnDrop>,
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
/// [`PollRead`] and [`PollWrite`] (and Tokio's `AsyncRead`/`AsyncWrite`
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

impl<M: ExecutionMode> PollRead for RawUpgraded<M> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.io.poll_read(cx, buf)
    }
}

impl<M: ExecutionMode> PollWrite for RawUpgraded<M> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.io.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.io.poll_write_vectored(cx, bufs)
    }
}

#[cfg(feature = "tokio")]
fn poll_tokio_read<T: PollRead>(
    io: &mut T,
    cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let dst = buf.initialize_unfilled();
    let cap = dst.len();
    match io.poll_read(cx, dst) {
        Poll::Ready(Ok(status)) => match validate_read_status(status, cap) {
            Ok(ReadStatus::Eof) => Poll::Ready(Ok(())),
            Ok(ReadStatus::Bytes(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Err(error) => Poll::Ready(Err(error)),
        },
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncRead for RawUpgraded<M> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_tokio_read(self.get_mut(), cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncWrite for RawUpgraded<M> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write(self.get_mut(), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_flush(self.get_mut(), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_shutdown(self.get_mut(), cx)
    }

    fn is_write_vectored(&self) -> bool {
        PollWrite::is_write_vectored(self)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write_vectored(self.get_mut(), cx, bufs)
    }
}

impl<M: ExecutionMode> PollRead for Upgraded<M> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let cap = buf.len();
        match self.inner.poll_read(cx, buf) {
            Poll::Ready(Ok(status)) => match validate_read_status(status, cap) {
                Ok(valid) => {
                    if let Some(channel) = &mut self.continuation {
                        channel.read(valid);
                    }
                    Poll::Ready(Ok(valid))
                }
                Err(error) => Poll::Ready(observation::io_error(
                    &self.continuation,
                    ChannelIoOperation::Read,
                    error,
                )),
            },
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Read,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<M: ExecutionMode> PollWrite for Upgraded<M> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.inner.poll_write(cx, buf) {
            Poll::Ready(Ok(accepted)) => match validate_write_len(accepted, buf.len()) {
                Ok(valid) => {
                    if let Some(channel) = &mut self.continuation {
                        channel.written(valid);
                    }
                    Poll::Ready(Ok(valid))
                }
                Err(error) => Poll::Ready(observation::io_error(
                    &self.continuation,
                    ChannelIoOperation::Write,
                    error,
                )),
            },
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Write,
                error,
            )),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Flush,
                error,
            )),
            result => result,
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.poll_shutdown(cx) {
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

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match self.inner.poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(accepted)) => match validate_write_len(accepted, offered) {
                Ok(valid) => {
                    if let Some(channel) = &mut self.continuation {
                        channel.written(valid);
                    }
                    Poll::Ready(Ok(valid))
                }
                Err(error) => Poll::Ready(observation::io_error(
                    &self.continuation,
                    ChannelIoOperation::Write,
                    error,
                )),
            },
            Poll::Ready(Err(error)) => Poll::Ready(observation::io_error(
                &self.continuation,
                ChannelIoOperation::Write,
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
    ) -> Poll<io::Result<()>> {
        poll_tokio_read(self.get_mut(), cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<M: ExecutionMode> tokio::io::AsyncWrite for Upgraded<M> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write(self.get_mut(), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_flush(self.get_mut(), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_shutdown(self.get_mut(), cx)
    }

    fn is_write_vectored(&self) -> bool {
        PollWrite::is_write_vectored(self)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write_vectored(self.get_mut(), cx, bufs)
    }
}

pub(crate) use driver::{
    LocalBufferedIo, LocalIo, PendingUpgradeSend, SendIo, on_upgrade, on_upgrade_local,
};
pub(crate) use local_handoff::{LocalH1Handoff, LocalUpgrade};
pub(crate) use observation::{HandoffMetadata, HandoffRequest};
