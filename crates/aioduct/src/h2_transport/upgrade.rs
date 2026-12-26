//! Bidirectional HTTP/2 `CONNECT` / Extended `CONNECT` tunnel I/O
//! ([`H2UpgradeIo`]).

#![forbid(unsafe_code)]

use std::io;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::pool::ActiveStreamPermit;

use super::error::aioduct_error_to_io;
use super::state::{ControlCommand, RecvReleaseFlush, StreamChannel};

/// Bidirectional DATA stream for any `2xx` HTTP/2 `CONNECT` or RFC 8441
/// Extended `CONNECT` tunnel.
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode` and
/// `LocalMode`.
pub(crate) struct H2UpgradeIo {
    channel: Arc<StreamChannel>,
    read_buf: Bytes,
    read_buf_remote_ended: bool,
    reclaimed: bool,
    permit: Option<ActiveStreamPermit>,
}

impl H2UpgradeIo {
    pub(crate) fn new(channel: Arc<StreamChannel>) -> Self {
        Self {
            channel,
            read_buf: Bytes::new(),
            read_buf_remote_ended: false,
            reclaimed: false,
            permit: None,
        }
    }

    pub(crate) fn attach_permit(&mut self, permit: Option<ActiveStreamPermit>) {
        self.permit = permit;
    }

    /// Reclaim unread bytes synchronously when `H2Driver` fails to deliver an
    /// `H2OpenedResponse` for a `2xx CONNECT` tunnel to a canceled caller,
    /// marking `reclaimed = true` so `Drop` skips redundant control commands.
    pub(super) fn reclaim_undelivered_bytes(&mut self) -> u32 {
        self.reclaimed = true;
        let extra = u32::try_from(self.read_buf.len()).unwrap_or(u32::MAX);
        self.read_buf = Bytes::new();
        extra.saturating_add(self.channel.reclaim_undelivered_unread_bytes())
    }
}

impl Read for H2UpgradeIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            let remote_ended = if n == this.read_buf.len() {
                this.read_buf = Bytes::new();
                mem::take(&mut this.read_buf_remote_ended)
            } else {
                this.read_buf.advance(n);
                this.read_buf_remote_ended
            };
            let flush = if remote_ended {
                RecvReleaseFlush::Immediate
            } else {
                RecvReleaseFlush::Deferred
            };
            this.channel
                .record_consumed(u32::try_from(n).unwrap_or(u32::MAX), flush);
            return Poll::Ready(Ok(()));
        }

        match this.channel.poll_tunnel_read_chunk(cx) {
            Poll::Pending => {
                this.channel.flush_pending_release_if_needed();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                this.channel.flush_pending_release();
                Poll::Ready(Err(aioduct_error_to_io(&err)))
            }
            Poll::Ready(Ok(None)) => {
                this.channel.flush_pending_release();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(Some(mut chunk))) => {
                let n = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..n]);
                if n < chunk.data.len() {
                    this.read_buf = chunk.data.split_off(n);
                    this.read_buf_remote_ended = chunk.remote_ended;
                }
                let flush = if chunk.remote_ended {
                    RecvReleaseFlush::Immediate
                } else {
                    RecvReleaseFlush::Deferred
                };
                if n > 0 {
                    this.channel
                        .record_consumed(u32::try_from(n).unwrap_or(u32::MAX), flush);
                } else if chunk.remote_ended {
                    this.channel.flush_pending_release();
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Write for H2UpgradeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.channel.poll_tunnel_write_slot(cx, buf.len()) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
            Poll::Ready(Ok((n, seq))) => {
                let data = Bytes::copy_from_slice(&buf[..n]);
                this.channel
                    .control()
                    .push_command(ControlCommand::TunnelWrite {
                        stream_id: this.channel.stream_id(),
                        seq,
                        data,
                        end_stream: false,
                    });
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.channel.poll_tunnel_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.channel.poll_tunnel_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
        }
    }
}

impl Drop for H2UpgradeIo {
    fn drop(&mut self) {
        if self.reclaimed {
            drop(self.permit.take());
            return;
        }
        let unread = self.read_buf.len();
        self.read_buf = Bytes::new();
        let cleanly_retired = self.channel.close_tunnel_consumer(unread);
        if cleanly_retired && let Some(ActiveStreamPermit::H2(lease)) = self.permit.as_mut() {
            lease.complete();
        }
        // Explicitly release any pooled stream permit AFTER closing the tunnel
        // consumer so flow-control credit and resets enqueue first.
        drop(self.permit.take());
    }
}
