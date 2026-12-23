//! Streaming HTTP/2 response body ([`H2RecvBody`]).

#![forbid(unsafe_code)]

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};

use crate::error::AioductError;

use super::state::StreamChannel;

/// Incoming HTTP/2 response body backed by [`StreamChannel`].
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode` and
/// `LocalMode`. Releasing each chunk returns flow-control credit to the
/// connection driver, and dropping an unread body cancels the stream.
pub(crate) struct H2RecvBody {
    channel: Option<Arc<StreamChannel>>,
    remaining_exact: Option<u64>,
    ended: bool,
}

impl H2RecvBody {
    pub(crate) fn new(channel: Arc<StreamChannel>) -> Self {
        let remaining_exact = channel.content_length();
        let ended = channel.is_recv_end_stream();
        Self {
            channel: Some(channel),
            remaining_exact,
            ended,
        }
    }

    /// Detached empty body used for `2xx CONNECT` responses where the live
    /// stream channel is transferred exclusively to [`super::H2UpgradeIo`].
    pub(crate) fn empty() -> Self {
        Self {
            channel: None,
            remaining_exact: Some(0),
            ended: true,
        }
    }
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let Some(channel) = &this.channel else {
            this.ended = true;
            return Poll::Ready(None);
        };
        let poll = channel.poll_next_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(rem) = &mut this.remaining_exact
                {
                    *rem = rem.saturating_sub(data.len() as u64);
                }
                if channel.is_recv_end_stream() {
                    this.ended = true;
                }
            }
            Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                this.ended = true;
            }
            Poll::Pending => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        if self.ended {
            return true;
        }
        self.channel
            .as_ref()
            .is_none_or(|channel| channel.is_recv_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            return SizeHint::with_exact(0);
        }
        match self.remaining_exact {
            Some(exact) => SizeHint::with_exact(exact),
            None => SizeHint::default(),
        }
    }
}

impl Drop for H2RecvBody {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take() {
            channel.close_recv_consumer(0, false);
        }
    }
}
