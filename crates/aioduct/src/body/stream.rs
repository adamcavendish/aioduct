use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use http_body::Body;

use crate::error::AioductError;
use crate::mode::{ExecutionMode, SendMode};
use crate::response::ResponseBody;

/// Async byte stream over a response body, parameterized by [`ExecutionMode`].
///
/// - `BodyStream` (default [`SendMode`]) is `Send` and used by poll-based
///   runtimes (`tokio`, `smol`).
/// - `BodyStream<LocalMode>` is `!Send` and used by completion-based runtimes
///   (`compio`).
///
/// Yields chunks of [`Bytes`] via [`next()`](BodyStream::next), and exposes
/// HTTP trailing headers via [`trailers()`](BodyStream::trailers) once the
/// stream is drained.
pub struct BodyStream<M: ExecutionMode = SendMode> {
    body: Option<ResponseBody<M>>,
    trailers: Option<HeaderMap>,
}

/// Future returned by [`BodyStream::next`].
///
/// - `BodyNext<'a>` (default [`SendMode`]) is `Send`.
/// - `BodyNext<'a, LocalMode>` is `!Send`:
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::BodyNext<'static, aioduct::LocalMode>>();
/// ```
#[must_use = "futures do nothing unless polled or awaited"]
pub struct BodyNext<'a, M: ExecutionMode = SendMode> {
    stream: &'a mut BodyStream<M>,
}

impl<M: ExecutionMode> std::fmt::Debug for BodyNext<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyNext").finish_non_exhaustive()
    }
}

impl<M: ExecutionMode> Future for BodyNext<'_, M> {
    type Output = Option<Result<Bytes, AioductError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().stream.poll_next(cx)
    }
}

impl<M: ExecutionMode> std::fmt::Debug for BodyStream<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyStream").finish()
    }
}

impl<M: ExecutionMode> BodyStream<M> {
    pub(crate) fn from_response_body(body: ResponseBody<M>) -> Self {
        Self {
            body: Some(body),
            trailers: None,
        }
    }

    /// Returns the next non-empty chunk of body data, or `None` when complete.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> BodyNext<'_, M> {
        BodyNext { stream: self }
    }

    /// Returns HTTP trailing headers captured when the response body completed,
    /// if the peer sent any. Returns `None` while the stream has not yet been
    /// drained or if no trailers were received.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, AioductError>>> {
        let Some(body) = self.body.as_mut() else {
            return Poll::Ready(None);
        };
        loop {
            match Pin::new(&mut *body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if !data.is_empty() => return Poll::Ready(Some(Ok(data))),
                    Ok(_) => continue,
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            match &mut self.trailers {
                                Some(existing) => existing.extend(trailers),
                                None => self.trailers = Some(trailers),
                            }
                        }
                    }
                },
                Poll::Ready(Some(Err(err))) => {
                    self.body = None;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    self.body = None;
                    return Poll::Ready(None);
                }
            }
        }
    }
}

#[cfg(test)]
impl BodyStream<SendMode> {
    pub(crate) fn new(body: super::RequestBodySend) -> Self {
        Self::from_response_body(ResponseBody::from_boxed(body))
    }
}
