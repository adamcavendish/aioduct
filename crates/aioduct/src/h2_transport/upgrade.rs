//! Bidirectional HTTP/2 `CONNECT` / Extended `CONNECT` tunnel I/O
//! ([`H2UpgradeIo`]).

#![forbid(unsafe_code)]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::pool::ActiveStreamPermit;

use super::error::aioduct_error_to_io;
use super::state::{ControlCommand, StreamChannel};

/// Bidirectional DATA stream for any `2xx` HTTP/2 `CONNECT` or RFC 8441
/// Extended `CONNECT` tunnel.
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode` and
/// `LocalMode`.
pub(crate) struct H2UpgradeIo {
    channel: Arc<StreamChannel>,
    read_buf: Bytes,
    permit: Option<ActiveStreamPermit>,
}

impl H2UpgradeIo {
    pub(crate) fn new(channel: Arc<StreamChannel>) -> Self {
        Self {
            channel,
            read_buf: Bytes::new(),
            permit: None,
        }
    }

    pub(crate) fn attach_permit(&mut self, permit: Option<ActiveStreamPermit>) {
        self.permit = permit;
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
            if n == this.read_buf.len() {
                this.read_buf = Bytes::new();
            } else {
                this.read_buf.advance(n);
            }
            this.channel.control().release_recv_capacity(
                this.channel.stream_id(),
                u32::try_from(n).unwrap_or(u32::MAX),
            );
            return Poll::Ready(Ok(()));
        }

        match this.channel.poll_tunnel_read_chunk(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(Some(mut chunk))) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf = chunk.split_off(n);
                }
                if n > 0 {
                    this.channel.control().release_recv_capacity(
                        this.channel.stream_id(),
                        u32::try_from(n).unwrap_or(u32::MAX),
                    );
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
