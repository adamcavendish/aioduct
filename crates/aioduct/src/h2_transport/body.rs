//! Streaming HTTP/2 response body ([`H2RecvBody`]).

#![forbid(unsafe_code)]

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};

use crate::error::AioductError;

use super::state::{H2Control, RecvReleaseSource, StreamChannel};

enum H2RecvBodyInner {
    Empty,
    /// Inline fast path for responses whose `HEADERS` and complete
    /// `DATA(END_STREAM)` arrived together in one driver read: zero
    /// `StreamChannel` allocation, zero mutex lock, zero-copy `Response::bytes`.
    Complete {
        data: Option<Bytes>,
        stream_id: u32,
        control: Arc<H2Control>,
    },
    Streaming {
        channel: Arc<StreamChannel>,
        remaining_exact: Option<u64>,
        ended: bool,
    },
}

/// Incoming HTTP/2 response body backed either inline (for single-read complete
/// responses) or by [`StreamChannel`] (for multi-read streaming responses).
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode` and
/// `LocalMode`. Releasing each chunk returns flow-control credit to the
/// connection driver, and dropping an unread body cancels the stream.
pub(crate) struct H2RecvBody {
    inner: H2RecvBodyInner,
}

impl H2RecvBody {
    pub(crate) fn streaming(channel: Arc<StreamChannel>) -> Self {
        let remaining_exact = channel.content_length();
        Self {
            inner: H2RecvBodyInner::Streaming {
                channel,
                remaining_exact,
                ended: false,
            },
        }
    }

    /// Inline fast-path body carrying a complete `DATA(END_STREAM)` payload
    /// received alongside `ResponseHeaders` in the same read.
    pub(crate) fn complete(stream_id: u32, control: Arc<H2Control>, data: Bytes) -> Self {
        if data.is_empty() {
            return Self::empty();
        }
        Self {
            inner: H2RecvBodyInner::Complete {
                data: Some(data),
                stream_id,
                control,
            },
        }
    }

    /// Detached empty body used for `HEADERS(END_STREAM)` and `2xx CONNECT`
    /// responses where no streaming [`StreamChannel`] body is needed.
    pub(crate) fn empty() -> Self {
        Self {
            inner: H2RecvBodyInner::Empty,
        }
    }

    /// Reclaim unread bytes synchronously when `H2Driver` fails to deliver an
    /// `H2OpenedResponse` to a canceled caller, marking the body ended so
    /// `Drop` does not push redundant control commands.
    pub(super) fn reclaim_undelivered_bytes(&mut self) -> u32 {
        match &mut self.inner {
            H2RecvBodyInner::Empty => 0,
            H2RecvBodyInner::Complete { data, .. } => data
                .take()
                .map_or(0, |unread| u32::try_from(unread.len()).unwrap_or(u32::MAX)),
            H2RecvBodyInner::Streaming { channel, ended, .. } => {
                *ended = true;
                channel.reclaim_undelivered_unread_bytes()
            }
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
        match &mut self.get_mut().inner {
            H2RecvBodyInner::Empty => Poll::Ready(None),
            H2RecvBodyInner::Complete { data, control, .. } => {
                if let Some(bytes) = data.take() {
                    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                    control.record_ended_stream_consumed(len);
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                } else {
                    Poll::Ready(None)
                }
            }
            H2RecvBodyInner::Streaming {
                channel,
                remaining_exact,
                ended,
            } => {
                let polled = channel.poll_next_frame_with_eof(cx);
                match &polled.poll {
                    Poll::Ready(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref()
                            && let Some(rem) = remaining_exact
                        {
                            *rem = rem.saturating_sub(data.len() as u64);
                        }
                        if polled.end_stream {
                            *ended = true;
                        }
                    }
                    Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                        *ended = true;
                    }
                    Poll::Pending => {}
                }
                polled.poll
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            H2RecvBodyInner::Empty => true,
            H2RecvBodyInner::Complete { data, .. } => data.is_none(),
            H2RecvBodyInner::Streaming { channel, ended, .. } => {
                *ended || channel.is_recv_end_stream()
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            H2RecvBodyInner::Empty => SizeHint::with_exact(0),
            H2RecvBodyInner::Complete { data, .. } => {
                SizeHint::with_exact(data.as_ref().map_or(0, |b| b.len() as u64))
            }
            H2RecvBodyInner::Streaming {
                channel,
                remaining_exact,
                ended,
            } => {
                if *ended || channel.is_recv_end_stream() {
                    return SizeHint::with_exact(0);
                }
                match *remaining_exact {
                    Some(exact) => SizeHint::with_exact(exact),
                    None => SizeHint::default(),
                }
            }
        }
    }
}

impl Drop for H2RecvBody {
    fn drop(&mut self) {
        match &mut self.inner {
            H2RecvBodyInner::Empty => {}
            H2RecvBodyInner::Complete {
                data,
                stream_id,
                control,
            } => {
                if let Some(unread) = data.take()
                    && !unread.is_empty()
                {
                    let len = u32::try_from(unread.len()).unwrap_or(u32::MAX);
                    control.release_recv_capacity(*stream_id, len, RecvReleaseSource::Discarded);
                }
            }
            H2RecvBodyInner::Streaming { channel, ended, .. } => {
                if *ended {
                    #[cfg(debug_assertions)]
                    debug_assert_eq!(channel.pending_release_for_assert(), 0);
                } else {
                    channel.close_recv_consumer(0);
                }
            }
        }
    }
}
