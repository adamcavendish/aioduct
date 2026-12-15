use std::cell::RefCell;
use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::rc::Rc;

use futures_channel::mpsc;
use futures_core::Stream;
use http_body::Body;

use super::{H1Return, HttpEngineCore, attach};
use crate::body::RequestBodyLocal;
use crate::client::HttpEngineLocal;
use crate::pool::{PoolKey, PooledConnection};
use crate::response::Response;
use crate::runtime::RuntimeLocal;

/// The Local response pipeline initially passes a Send body through shared
/// hooks. Only a terminal message crosses that boundary. The pool and sender
/// stay on their establishing runtime.
#[derive(Clone, Default)]
pub(in crate::client) struct LocalH1Returns(Rc<RefCell<Option<ActiveLocalReturns>>>);

struct ActiveLocalReturns {
    returns: Rc<Returns>,
    send: mpsc::UnboundedSender<(u64, bool)>,
}

struct Returns {
    pending: RefCell<HashMap<u64, H1Return<RequestBodyLocal>>>,
    next: std::cell::Cell<u64>,
    recv: RefCell<mpsc::UnboundedReceiver<(u64, bool)>>,
}

impl Returns {
    fn finish<R: RuntimeLocal>(&self, (id, complete): (u64, bool)) {
        let exchange = self.pending.borrow_mut().remove(&id);
        if let Some(exchange) = exchange
            && complete
            && let Some(wait) = exchange.complete()
        {
            R::spawn_local(wait);
        }
    }

    async fn run<R: RuntimeLocal>(&self) {
        while let Some(event) =
            poll_fn(|cx| Pin::new(&mut *self.recv.borrow_mut()).poll_next(cx)).await
        {
            self.finish::<R>(event);
        }
    }
}

impl LocalH1Returns {
    /// A sequential request can arrive before the return task's next poll.
    /// Apply completed exchanges synchronously before looking up a sender.
    pub(in crate::client) fn flush<R: RuntimeLocal>(&self) {
        let returns = self
            .0
            .borrow()
            .as_ref()
            .map(|active| Rc::clone(&active.returns));
        if let Some(returns) = returns {
            loop {
                let event = returns.recv.borrow_mut().try_recv();
                let Ok(event) = event else { break };
                returns.finish::<R>(event);
            }
        }
    }

    pub(super) fn attach<R: RuntimeLocal>(
        &self,
        exchange: H1Return<RequestBodyLocal>,
        resp: Response,
    ) -> Response {
        let close = exchange.close_on_drop();
        let (returns, send, start) = {
            let mut slot = self.0.borrow_mut();
            let active = slot.get_or_insert_with(|| {
                let (send, recv) = mpsc::unbounded();
                let returns = Rc::new(Returns {
                    pending: Default::default(),
                    next: Default::default(),
                    recv: RefCell::new(recv),
                });
                ActiveLocalReturns { returns, send }
            });
            let start = Rc::strong_count(&active.returns) == 1;
            (Rc::clone(&active.returns), active.send.clone(), start)
        };
        let mut id = returns.next.get();
        let mut pending = returns.pending.borrow_mut();
        while pending.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        returns.next.set(id.wrapping_add(1));
        pending.insert(id, exchange);
        drop(pending);
        if start {
            R::spawn_local(async move {
                returns.run::<R>().await;
            });
        }
        attach(resp, close, move |complete| {
            let _ = send.unbounded_send((id, complete));
        })
    }
}

impl<R: RuntimeLocal, C, O> HttpEngineLocal<R, C, O> {
    pub(in crate::client) async fn finish_response_local(
        &self,
        key: PoolKey,
        mut conn: PooledConnection<RequestBodyLocal>,
        resp: Response,
        method: &http::Method,
        request_body_empty: bool,
    ) -> Response {
        let mut resp = HttpEngineCore::retain_stream_permit(resp, method, &mut conn);
        if !self.core.no_connection_reuse {
            self.core.pool.ensure_reaper_local::<R>();
        }
        if let Some(handoff) = &conn.local_h1_handoff
            && let Some(upgrade) = handoff.finish_headers(
                HttpEngineCore::<RequestBodyLocal>::is_handoff(&resp, method),
            )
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
        self.h1_returns.attach::<R>(exchange, resp)
    }
}
