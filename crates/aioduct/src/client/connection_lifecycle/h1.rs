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
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::CloseOnDrop;

mod local;
pub(crate) use local::LocalH1Returns;

/// Shared deferred return path for HTTP/1.1 `Send` responses.
///
/// Polling or dropping a `Send` response can happen outside the runtime that
/// established the connection. A single lazy worker task per engine handles
/// exchanges whose upload or Hyper driver still needs polling after the
/// response body ends, avoiding a per-response task spawn and `oneshot`
/// allocation on the hot path.
#[derive(Clone, Default)]
pub struct SendH1Returns(Arc<OnceLock<mpsc::UnboundedSender<H1Return<RequestBodySend>>>>);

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

/// Terminal return state for an HTTP/1.1 response body.
trait H1BodyTerminal: Unpin {
    fn on_complete(&mut self, complete: bool);

    fn is_awaiting_ready(&self) -> bool {
        false
    }

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
}

impl<F: FnOnce(bool) + Unpin> H1BodyTerminal for Option<F> {
    fn on_complete(&mut self, complete: bool) {
        if let Some(finish) = self.take() {
            finish(complete);
        }
    }
}

enum SendTerminal {
    Active {
        exchange: H1Return<RequestBodySend>,
        deferred: Option<mpsc::UnboundedSender<H1Return<RequestBodySend>>>,
        wait_for_ready_on_eof: bool,
    },
    /// Response body reached end-of-stream with no upload in flight while
    /// Hyper's H1 driver had not yet flipped `SendRequest::is_ready()` to true.
    /// Poll readiness directly before yielding EOF `None` so sequential
    /// requests see the connection back in the pool deterministically.
    AwaitingReady {
        exchange: H1Return<RequestBodySend>,
        deferred: Option<mpsc::UnboundedSender<H1Return<RequestBodySend>>>,
    },
    Done,
}

impl H1BodyTerminal for SendTerminal {
    fn on_complete(&mut self, complete: bool) {
        match std::mem::replace(self, Self::Done) {
            Self::Active {
                exchange,
                deferred,
                wait_for_ready_on_eof,
            } if complete => {
                if exchange.ready_to_finish() {
                    exchange.finish();
                } else if wait_for_ready_on_eof {
                    *self = Self::AwaitingReady { exchange, deferred };
                } else if let Some(deferred) = deferred {
                    let _ = deferred.unbounded_send(exchange);
                }
            }
            Self::AwaitingReady { exchange, deferred } => {
                // Only reached from Drop when a caller stops reading after the
                // final data/trailers frame without polling for EOF None.
                if exchange.ready_to_finish() {
                    exchange.finish();
                } else if let Some(deferred) = deferred {
                    let _ = deferred.unbounded_send(exchange);
                }
            }
            Self::Active { .. } | Self::Done => {}
        }
    }

    fn is_awaiting_ready(&self) -> bool {
        matches!(self, Self::AwaitingReady { .. })
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Self::AwaitingReady { exchange, .. } = self else {
            return Poll::Ready(());
        };
        let ready = ready!(exchange.connection.poll_ready(cx));
        if let Self::AwaitingReady { exchange, .. } = std::mem::replace(self, Self::Done)
            && ready
        {
            exchange.finish();
        }
        Poll::Ready(())
    }
}

/// Lives inside the raw body, below decoding, timeouts, SSE and Send-to-Local
/// conversion. Only the first terminal frame can transfer this exchange.
struct H1Body<T: H1BodyTerminal> {
    inner: ResponseBody,
    close: Option<CloseOnDrop>,
    terminal: T,
}

impl<T: H1BodyTerminal> H1Body<T> {
    fn end(&mut self, complete: bool) {
        if let Some(close) = self.close.take()
            && complete
        {
            close.disarm();
        }
        self.terminal.on_complete(complete);
    }
}

impl<T: H1BodyTerminal> Drop for H1Body<T> {
    //= references/rfc/rfc9112.txt#section-9.3
    //# Likewise, a
    //# client MUST read the entire response message body if it intends to
    //# reuse the same connection for a subsequent request.
    fn drop(&mut self) {
        self.end(false);
    }
}

impl<T: H1BodyTerminal> Body for H1Body<T> {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.terminal.is_awaiting_ready() {
            ready!(this.terminal.poll_ready(cx));
            return Poll::Ready(None);
        }
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        match &frame {
            None => {
                this.end(true);
                if this.terminal.is_awaiting_ready() {
                    ready!(this.terminal.poll_ready(cx));
                }
            }
            Some(Err(_)) => this.end(false),
            Some(Ok(frame)) if frame.is_trailers() || this.inner.is_end_stream() => {
                this.end(true);
            }
            _ => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        !self.terminal.is_awaiting_ready() && self.inner.is_end_stream()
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
        //= references/rfc/rfc9112.txt#section-9.6
        //# A client that sends a "close" connection option MUST NOT send further
        //# requests on that connection (after the one containing the "close")
        //# and MUST close the connection after reading the final response
        //# message corresponding to this request.
        //
        //= references/rfc/rfc9112.txt#section-9.6
        //# A client that receives a "close" connection option MUST cease sending
        //# requests on that connection and close the connection after reading
        //# the response message containing the "close" connection option; if
        //# additional pipelined requests had been sent on the connection, the
        //# client SHOULD NOT assume that they will be processed by the server.
        //
        // Close after the final response even when an unfinished request body
        // prevents Hyper from becoming ready.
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

    fn close_on_drop(&self) -> Option<CloseOnDrop> {
        self.connection
            .task_group
            .as_ref()
            .map(|group| group.close_on_drop())
    }
}

impl H1Return<RequestBodySend> {
    fn attach_send_body(
        self,
        response: Response,
        deferred: Option<mpsc::UnboundedSender<Self>>,
        wait_for_ready_on_eof: bool,
    ) -> Response {
        let close = self.close_on_drop();
        attach_terminal(
            response,
            close,
            SendTerminal::Active {
                exchange: self,
                deferred,
                wait_for_ready_on_eof,
            },
        )
    }
}

fn attach_terminal<T: H1BodyTerminal + Send + 'static>(
    response: Response,
    close: Option<CloseOnDrop>,
    terminal: T,
) -> Response {
    response.map_body(|inner| {
        ResponseBody::from_boxed(
            H1Body {
                inner,
                close,
                terminal,
            }
            .boxed_unsync(),
        )
    })
}

fn attach<F: FnOnce(bool) + Send + Unpin + 'static>(
    response: Response,
    close: Option<CloseOnDrop>,
    finish: F,
) -> Response {
    attach_terminal(response, close, Some(finish))
}

impl<B: 'static> HttpEngineCore<B> {
    fn response_return(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<B>,
        resp: &Response,
        method: &http::Method,
    ) -> Option<H1Return<B>> {
        //= references/rfc/rfc9110.txt#section-15.2.2
        //# The 101 (Switching Protocols) status code indicates that the server
        //# understands and is willing to comply with the client's request, via
        //# the Upgrade header field (Section 7.8), for a change in the
        //# application protocol being used on this connection.  The server MUST
        //# generate an Upgrade header field in the response that indicates which
        //# protocol(s) will be in effect after this response.
        if Self::is_handoff(resp, method) && conn.is_h1() {
            if resp.pending_upgrade.is_some() {
                conn.detach_h1_for_upgrade();
            }
            return None;
        }
        //= references/rfc/rfc9110.txt#section-7.8
        //# A client MAY send a list of protocol names in the Upgrade header
        //# field of a request to invite the server to switch to one or more of
        //# the named protocols, in order of descending preference, before
        //# sending the final response.  A server MAY ignore a received Upgrade
        //# header field if it wishes to continue using the current protocol on
        //# that connection.  Upgrade cannot be used to insist on a protocol
        //# change.
        if conn.is_h1() {
            //= references/rfc/rfc9112.txt#section-9.6
            //# A client that sends a "close" connection option MUST NOT send further
            //# requests on that connection (after the one containing the "close")
            //# and MUST close the connection after reading the final response
            //# message corresponding to this request.
            //
            //= references/rfc/rfc9112.txt#section-9.6
            //# A client that receives a "close" connection option MUST cease sending
            //# requests on that connection and close the connection after reading
            //# the response message containing the "close" connection option; if
            //# additional pipelined requests had been sent on the connection, the
            //# client SHOULD NOT assume that they will be processed by the server.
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
    pub(in crate::client) async fn finish_response_send(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<RequestBodySend>,
        resp: Response,
        method: &http::Method,
        request_body_empty: bool,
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
                if request_body_empty {
                    pending.await;
                } else {
                    R::spawn_send(pending);
                }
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
        exchange.attach_send_body(resp, deferred, request_body_empty)
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
