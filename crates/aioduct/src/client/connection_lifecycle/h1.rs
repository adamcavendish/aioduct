use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use futures_channel::mpsc;
use futures_core::Stream;
use http_body::{Body, Frame, SizeHint};

use crate::body::BoxBodySend;
use crate::client::HttpEngine;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::response::{Response, ResponseBody};
use crate::runtime::task_group::CloseOnDrop;
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

use super::HttpEngineCore;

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
pub struct SendH1Returns(Arc<OnceLock<mpsc::UnboundedSender<H1Return<BoxBodySend>>>>);

impl SendH1Returns {
    fn sender<R: RuntimePoll>(&self) -> mpsc::UnboundedSender<H1Return<BoxBodySend>> {
        self.0
            .get_or_init(|| {
                let (send, mut recv) = mpsc::unbounded::<H1Return<BoxBodySend>>();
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

enum H1Terminal<B> {
    Active {
        exchange: H1Return<B>,
        deferred: Option<mpsc::UnboundedSender<H1Return<B>>>,
        wait_for_ready_on_eof: bool,
    },
    /// Response body reached end-of-stream with no upload in flight while
    /// Hyper's H1 driver had not yet flipped `SendRequest::is_ready()` to true.
    /// Poll readiness directly before yielding EOF `None` so sequential
    /// requests see the connection back in the pool deterministically.
    AwaitingReady {
        exchange: H1Return<B>,
        deferred: Option<mpsc::UnboundedSender<H1Return<B>>>,
    },
    Done,
}

impl<B: 'static> H1Terminal<B> {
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

/// Lives inside the raw body, below decoding, timeouts, and SSE.
/// Only the first terminal frame can transfer this exchange.
pub struct H1Body<M: ExecutionMode> {
    inner: ResponseBody<M>,
    close: Option<CloseOnDrop>,
    terminal: H1Terminal<M::BoxBody>,
}

impl<M: ExecutionMode> H1Body<M> {
    fn end(&mut self, complete: bool) {
        if let Some(close) = self.close.take()
            && complete
        {
            close.disarm();
        }
        self.terminal.on_complete(complete);
    }
}

impl<M: ExecutionMode> Drop for H1Body<M> {
    //= references/rfc/rfc9112.txt#section-9.3
    //# Likewise, a
    //# client MUST read the entire response message body if it intends to
    //# reuse the same connection for a subsequent request.
    fn drop(&mut self) {
        self.end(false);
    }
}

impl<M: ExecutionMode> Body for H1Body<M> {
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

pub(in crate::client) struct H1Return<B> {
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

    fn attach_body<M: ExecutionMode<BoxBody = B>>(
        self,
        response: Response<ResponseBody<M>>,
        deferred: Option<mpsc::UnboundedSender<Self>>,
        wait_for_ready_on_eof: bool,
    ) -> Response<ResponseBody<M>> {
        let close = self.close_on_drop();
        response.map_body(|inner| {
            ResponseBody::from_boxed(M::box_h1_body(H1Body {
                inner,
                close,
                terminal: H1Terminal::Active {
                    exchange: self,
                    deferred,
                    wait_for_ready_on_eof,
                },
            }))
        })
    }
}

impl<B: 'static> HttpEngineCore<B> {
    fn response_return<RB>(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<B>,
        resp: &Response<RB>,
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

/// Mode-specific synchronous hooks for [`HttpEngine::finish_response_with_receipt`].
pub(in crate::client) trait FinishResponseMode<R: RuntimeCompletion>:
    ExecutionMode
{
    fn ensure_reaper(pool: &ConnectionPool<Self::BoxBody>);

    fn attach_upgrade_handoff(
        conn: &PooledConnection<Self::BoxBody>,
        resp: &mut Response<ResponseBody<Self>>,
        method: &http::Method,
    );

    fn spawn_return_completion(exchange: H1Return<Self::BoxBody>);

    fn h1_return_sender(
        returns: &Self::H1Returns,
    ) -> mpsc::UnboundedSender<H1Return<Self::BoxBody>>;
}

impl<R: RuntimePoll> FinishResponseMode<R> for SendMode {
    #[inline]
    fn ensure_reaper(pool: &ConnectionPool<Self::BoxBody>) {
        pool.ensure_reaper::<R>();
    }

    #[inline]
    fn attach_upgrade_handoff(
        conn: &PooledConnection<Self::BoxBody>,
        resp: &mut Response<ResponseBody<Self>>,
        method: &http::Method,
    ) {
        if conn.is_h1()
            && HttpEngineCore::<Self::BoxBody>::is_handoff(resp, method)
            && let Some(group) = &conn.task_group
        {
            crate::upgrade::PendingUpgradeSend::attach::<R>(resp, group);
        }
    }

    #[inline]
    fn spawn_return_completion(exchange: H1Return<Self::BoxBody>) {
        if let Some(pending) = exchange.complete() {
            R::spawn_send(pending);
        }
    }

    #[inline]
    fn h1_return_sender(
        returns: &Self::H1Returns,
    ) -> mpsc::UnboundedSender<H1Return<Self::BoxBody>> {
        returns.sender::<R>()
    }
}

impl<R: RuntimeLocal> FinishResponseMode<R> for LocalMode {
    #[inline]
    fn ensure_reaper(pool: &ConnectionPool<Self::BoxBody>) {
        pool.ensure_reaper_local::<R>();
    }

    #[inline]
    fn attach_upgrade_handoff(
        conn: &PooledConnection<Self::BoxBody>,
        resp: &mut Response<ResponseBody<Self>>,
        method: &http::Method,
    ) {
        if let Some(handoff) = &conn.local_h1_handoff
            && let Some(upgrade) =
                handoff.finish_headers(HttpEngineCore::<Self::BoxBody>::is_handoff(resp, method))
            && let Some(group) = &conn.task_group
        {
            upgrade.attach(resp, group);
        }
    }

    #[inline]
    fn spawn_return_completion(exchange: H1Return<Self::BoxBody>) {
        if let Some(wait) = exchange.complete() {
            R::spawn_local(wait);
        }
    }

    #[inline]
    fn h1_return_sender(
        returns: &Self::H1Returns,
    ) -> mpsc::UnboundedSender<H1Return<Self::BoxBody>> {
        returns.sender::<R>()
    }
}

impl<R: RuntimeCompletion, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::client) async fn finish_response(
        &self,
        key: PoolKey,
        conn: PooledConnection<M::BoxBody>,
        resp: Response<ResponseBody<M>>,
        method: &http::Method,
        request_body_empty: bool,
    ) -> Response<ResponseBody<M>>
    where
        M: FinishResponseMode<R>,
    {
        self.finish_response_with_receipt(
            key,
            conn,
            resp,
            method,
            request_body_empty,
            crate::client::RetryAfterReceipt::Skip,
        )
        .await
    }

    pub(in crate::client) async fn finish_response_with_receipt(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<M::BoxBody>,
        resp: Response<ResponseBody<M>>,
        method: &http::Method,
        request_body_empty: bool,
        retry_after_receipt: crate::client::RetryAfterReceipt,
    ) -> Response<ResponseBody<M>>
    where
        M: FinishResponseMode<R>,
    {
        let mut resp = HttpEngineCore::retain_stream_permit(resp, method, &mut conn);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.core.h3_endpoint.is_some() && key.proxy_route != crate::pool::ProxyRoute::DIRECT {
            resp.extensions_mut().insert(crate::client::ProxiedResponse);
        }
        if !self.core.no_connection_reuse {
            M::ensure_reaper(&self.core.pool);
        }
        M::attach_upgrade_handoff(&conn, &mut resp, method);
        let Some(exchange) = self.core.response_return(key, conn, &resp, method) else {
            return resp;
        };
        if resp.body_mut().is_end_stream() {
            if request_body_empty {
                if let Some(pending) = exchange.complete() {
                    if retry_after_receipt == crate::client::RetryAfterReceipt::Capture
                        && (resp.headers().contains_key(http::header::RETRY_AFTER)
                            || resp.status() == http::StatusCode::NOT_MODIFIED)
                    {
                        resp.extensions_mut()
                            .insert(crate::client::RetryAfterReceivedAt(
                                self.core.clock.clock_for_runtime::<R>().now(),
                            ));
                    }
                    pending.await;
                }
            } else {
                M::spawn_return_completion(exchange);
            }
            return resp;
        }
        // Polling or dropping a response can happen outside this runtime in
        // `SendMode`, or while an upload is still draining. Arrange a return
        // path now only when the upload/driver may still need polling after
        // the response has ended.
        let deferred = if exchange.ready_to_finish() {
            None
        } else {
            Some(M::h1_return_sender(&self.h1_returns))
        };
        exchange.attach_body(resp, deferred, request_body_empty)
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
