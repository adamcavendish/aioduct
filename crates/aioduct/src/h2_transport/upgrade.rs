//! Bidirectional HTTP/2 `CONNECT` / Extended `CONNECT` tunnel I/O
//! ([`H2UpgradeIo`]).

#![forbid(unsafe_code)]

use std::io;
use std::mem;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};

use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::pool::ActiveStreamPermit;

use super::error::aioduct_error_to_io;
use super::state::{ControlCommand, RecvReleaseFlush, StreamChannel};

/// Bidirectional DATA stream for any `2xx` HTTP/2 `CONNECT` or RFC 8441
/// Extended `CONNECT` tunnel.
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode` and
/// `LocalMode`.
pub struct H2UpgradeIo {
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

impl PollRead for H2UpgradeIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }

        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.len());
            buf[..n].copy_from_slice(&self.read_buf[..n]);
            let remote_ended = if n == self.read_buf.len() {
                self.read_buf = Bytes::new();
                mem::take(&mut self.read_buf_remote_ended)
            } else {
                self.read_buf.advance(n);
                self.read_buf_remote_ended
            };
            let flush = if remote_ended {
                RecvReleaseFlush::Immediate
            } else {
                RecvReleaseFlush::Deferred
            };
            self.channel
                .record_consumed(u32::try_from(n).unwrap_or(u32::MAX), flush);
            return Poll::Ready(Ok(ReadStatus::Bytes(n)));
        }

        loop {
            match self.channel.poll_tunnel_read_chunk(cx) {
                Poll::Pending => {
                    self.channel.flush_pending_release_if_needed();
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) => {
                    self.channel.flush_pending_release();
                    return Poll::Ready(Err(aioduct_error_to_io(&err)));
                }
                Poll::Ready(Ok(None)) => {
                    self.channel.flush_pending_release();
                    return Poll::Ready(Ok(ReadStatus::Eof));
                }
                Poll::Ready(Ok(Some(mut chunk))) => {
                    if chunk.data.is_empty() {
                        if chunk.remote_ended {
                            self.channel.flush_pending_release();
                        }
                        continue;
                    }
                    let n = chunk.data.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk.data[..n]);
                    if n < chunk.data.len() {
                        self.read_buf = chunk.data.split_off(n);
                        self.read_buf_remote_ended = chunk.remote_ended;
                    }
                    let flush = if chunk.remote_ended {
                        RecvReleaseFlush::Immediate
                    } else {
                        RecvReleaseFlush::Deferred
                    };
                    self.channel
                        .record_consumed(u32::try_from(n).unwrap_or(u32::MAX), flush);
                    return Poll::Ready(Ok(ReadStatus::Bytes(n)));
                }
            }
        }
    }
}

impl PollWrite for H2UpgradeIo {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.channel.poll_tunnel_write_slot(cx, buf.len()) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
            Poll::Ready(Ok((n, seq))) => {
                let data = Bytes::copy_from_slice(&buf[..n]);
                self.channel
                    .control()
                    .push_command(ControlCommand::TunnelWrite {
                        stream_id: self.channel.stream_id(),
                        seq,
                        data,
                        end_stream: false,
                    });
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.channel.poll_tunnel_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(aioduct_error_to_io(&err))),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.channel.poll_tunnel_shutdown(cx) {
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
