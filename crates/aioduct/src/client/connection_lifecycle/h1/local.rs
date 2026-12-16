use std::cell::OnceCell;
use std::future::poll_fn;
use std::pin::Pin;
use std::rc::Rc;

use futures_channel::mpsc;
use futures_core::Stream;
use http_body::Body;

use super::{H1Return, HttpEngineCore};
use crate::body::BoxBodyLocal;
use crate::client::HttpEngineLocal;
use crate::mode::LocalMode;
use crate::pool::{PoolKey, PooledConnection};
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimeLocal;

/// Shared deferred return path for HTTP/1.1 `LocalMode` responses.
///
/// Mirrors [`SendH1Returns`](super::SendH1Returns) on the single-threaded local
/// runtime: a single lazy worker task per engine drains exchanges whose upload
/// or Hyper driver still needs polling after the response body ends, while
/// already-ready and EOF-ready exchanges return synchronously without spawning.
#[derive(Clone, Default)]
pub struct LocalH1Returns(Rc<OnceCell<mpsc::UnboundedSender<H1Return<BoxBodyLocal>>>>);

impl LocalH1Returns {
    pub(super) fn sender<R: RuntimeLocal>(&self) -> mpsc::UnboundedSender<H1Return<BoxBodyLocal>> {
        self.0
            .get_or_init(|| {
                let (send, mut recv) = mpsc::unbounded::<H1Return<BoxBodyLocal>>();
                R::spawn_local(async move {
                    while let Some(exchange) = poll_fn(|cx| Pin::new(&mut recv).poll_next(cx)).await
                    {
                        if let Some(wait) = exchange.complete() {
                            R::spawn_local(wait);
                        }
                    }
                });
                send
            })
            .clone()
    }
}

impl<R: RuntimeLocal, C, O> HttpEngineLocal<R, C, O> {
    pub(in crate::client) async fn finish_response_local(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<BoxBodyLocal>,
        resp: Response<ResponseBody<LocalMode>>,
        method: &http::Method,
        request_body_empty: bool,
    ) -> Response<ResponseBody<LocalMode>> {
        let mut resp = HttpEngineCore::retain_stream_permit(resp, method, &mut conn);
        if !self.core.no_connection_reuse {
            self.core.pool.ensure_reaper_local::<R>();
        }
        if let Some(handoff) = &conn.local_h1_handoff
            && let Some(upgrade) =
                handoff.finish_headers(HttpEngineCore::<BoxBodyLocal>::is_handoff(&resp, method))
            && let Some(group) = &conn.task_group
        {
            upgrade.attach(&mut resp, group);
        }
        let Some(exchange) = self.core.response_return(key, conn, &resp, method) else {
            return resp;
        };
        if resp.body_mut().is_end_stream() {
            if let Some(wait) = exchange.complete() {
                if request_body_empty {
                    wait.await;
                } else {
                    R::spawn_local(wait);
                }
            }
            return resp;
        }
        let deferred = if exchange.ready_to_finish() {
            None
        } else {
            Some(self.h1_returns.sender::<R>())
        };
        exchange.attach_body(resp, deferred, request_body_empty)
    }
}
