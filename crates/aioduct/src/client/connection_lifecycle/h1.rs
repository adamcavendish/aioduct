use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use futures_channel::mpsc;
use futures_core::Stream;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;

use super::HttpEngineCore;
use crate::body::RequestBodySend;
use crate::client::HttpEngineSend;
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::response::{Response, ResponseBodySend};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::CloseOnDrop;

mod local;
pub(in crate::client) use local::LocalH1Returns;

/// Shared deferred return path for HTTP/1.1 `Send` responses.
///
/// Polling or dropping a `Send` response can happen outside the runtime that
/// established the connection. A single lazy worker task per engine handles
/// exchanges whose upload or Hyper driver still needs polling after the
/// response body ends, avoiding a per-response task spawn and `oneshot`
/// allocation on the hot path.
#[derive(Clone, Default)]
pub(in crate::client) struct SendH1Returns(
    Arc<OnceLock<mpsc::UnboundedSender<H1Return<RequestBodySend>>>>,
);

impl SendH1Returns {
    fn sender<R: RuntimePoll>(&self) -> mpsc::UnboundedSender<H1Return<RequestBodySend>> {
        self.0
            .get_or_init(|| {
                let (send, mut recv) = mpsc::unbounded::<H1Return<RequestBodySend>>();
                R::spawn_send(async move {
                    while let Some(exchange) = poll_fn(|cx| Pin::new(&mut recv).poll_next(cx)).await
                    {
                        if let Some(wait) = exchange.complete() {
                            R::spawn_send(wait);
                        }
                    }
                });
                send
            })
            .clone()
    }
}

/// Lives inside the raw body, below decoding, timeouts, SSE and Send-to-Local
/// conversion. Only the first terminal frame can transfer this exchange.
struct H1Body<F: FnOnce(bool)> {
    inner: ResponseBodySend,
    close: Option<CloseOnDrop>,
    finish: Option<F>,
}

impl<F: FnOnce(bool)> H1Body<F> {
    fn end(&mut self, complete: bool) {
        let Some(finish) = self.finish.take() else {
            return;
        };
        if let Some(close) = self.close.take()
            && complete
        {
            close.disarm();
        }
        finish(complete);
    }
}

impl<F: FnOnce(bool)> Drop for H1Body<F> {
    fn drop(&mut self) {
        self.end(false);
    }
}

impl<F: FnOnce(bool) + Unpin> Body for H1Body<F> {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        match &frame {
            None => this.end(true),
            Some(Err(_)) => this.end(false),
            Some(Ok(frame)) if frame.is_trailers() || this.inner.is_end_stream() => this.end(true),
            _ => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct H1Return<B> {
    connection: PooledConnection<B>,
    pool: ConnectionPool<B>,
    after_response: AfterResponse,
}

enum AfterResponse {
    Reuse(PoolKey),
    FinishUpload,
    Close,
}

impl<B: 'static> H1Return<B> {
    fn ready_to_finish(&self) -> bool {
        // RFC 9112 §9.6 requires closing after the final response even when
        // an unfinished request body prevents Hyper from becoming ready.
        matches!(self.after_response, AfterResponse::Close) || self.connection.is_ready()
    }

    fn finish(self) {
        if let AfterResponse::Reuse(key) = self.after_response {
            self.pool.checkin(key, self.connection);
        }
    }

    fn complete(mut self) -> Option<impl Future<Output = ()> + use<B>> {
        if self.ready_to_finish() {
            self.finish();
            return None;
        }
        Some(async move {
            if poll_fn(|cx| self.connection.poll_ready(cx)).await {
                self.finish();
            }
        })
    }

    fn body<F>(self, response: Response, finish: F) -> Response
    where
        F: FnOnce(Self, bool) + Send + Unpin + 'static,
        Self: Send + Unpin + 'static,
    {
        let close = self.close_on_drop();
        attach(response, close, move |complete| finish(self, complete))
    }

    fn close_on_drop(&self) -> Option<CloseOnDrop> {
        self.connection
            .task_group
            .as_ref()
            .map(|group| group.close_on_drop())
    }
}

fn attach<F: FnOnce(bool) + Send + Unpin + 'static>(
    response: Response,
    close: Option<CloseOnDrop>,
    finish: F,
) -> Response {
    response.map_body(|inner| {
        ResponseBodySend::from_boxed(
            H1Body {
                inner,
                close,
                finish: Some(finish),
            }
            .boxed_unsync(),
        )
    })
}

impl<B: 'static> HttpEngineCore<B> {
    fn response_return(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<B>,
        resp: &Response,
        method: &http::Method,
    ) -> Option<H1Return<B>> {
        if Self::is_handoff(resp, method) && conn.is_h1() {
            if resp.pending_upgrade.is_some() {
                conn.detach_h1_for_upgrade();
            }
            return None;
        }
        if conn.is_h1() {
            let after_response = if conn.h1_request_close
                || crate::message_framing::connection_close(resp.version(), resp.headers())
            {
                AfterResponse::Close
            } else if self.no_connection_reuse {
                AfterResponse::FinishUpload
            } else {
                AfterResponse::Reuse(match &conn.key {
                    Some(owner) if owner != &key => owner.clone(),
                    _ => key,
                })
            };
            Some(H1Return {
                pool: self.pool.clone(),
                after_response,
                connection: conn,
            })
        } else {
            if !self.no_connection_reuse && !Self::should_skip_checkin(resp, method) {
                self.checkin_connection(key, conn);
            }
            None
        }
    }
}

impl<R: RuntimePoll, C, O> HttpEngineSend<R, C, O> {
    pub(in crate::client) fn finish_response_send(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<RequestBodySend>,
        resp: Response,
        method: &http::Method,
    ) -> Response {
        let mut resp = HttpEngineCore::retain_stream_permit(resp, method, &mut conn);
        if !self.core.no_connection_reuse {
            self.core.pool.ensure_reaper::<R>();
        }
        if conn.is_h1()
            && HttpEngineCore::<RequestBodySend>::is_handoff(&resp, method)
            && let Some(group) = &conn.task_group
        {
            crate::upgrade::PendingUpgradeSend::attach::<R>(&mut resp, group);
        }
        let Some(exchange) = self.core.response_return(key, conn, &resp, method) else {
            return resp;
        };
        if resp.body_mut().is_end_stream() {
            if let Some(pending) = exchange.complete() {
                R::spawn_send(pending);
            }
            return resp;
        }
        // Polling or dropping a Send response can happen outside this runtime.
        // Arrange a return path now only when the upload/driver may still
        // need polling after the response has ended.
        let deferred = if exchange.ready_to_finish() {
            None
        } else {
            Some(self.h1_returns.sender::<R>())
        };
        exchange.body(resp, move |exchange, complete| {
            if complete {
                if exchange.ready_to_finish() {
                    exchange.finish();
                } else if let Some(deferred) = deferred {
                    let _ = deferred.unbounded_send(exchange);
                }
            }
        })
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
