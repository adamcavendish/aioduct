//! A discovery deadline can expire while the OS is still resolving a name.
//! Keep these calls off both runtime workers and the shared blocking executor.

mod pool;

use std::future::Future;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::Poll;

use event_listener::Event;
use futures_util::stream;
use scoped_tls::scoped_thread_local;

use super::{EndpointAnswers, EndpointQuery, Resolve, lookup_all};
use crate::runtime::endpoint_resolution::system_list_answers;
use pool::Pool;

static POOL: LazyLock<Arc<Pool>> = LazyLock::new(|| Arc::new(Pool::default()));

// The public query carries DNS data, not an engine handle. Built-in combinators
// can construct a nested stream either synchronously or on a later poll. Scope
// each call separately so a Send stream can also migrate between executors.
scoped_thread_local!(static CLIENT: Arc<Client>);

#[derive(Default)]
struct Client {
    closed: AtomicBool,
    shutdown: Event,
}

impl Client {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct ClientResolver {
    inner: Arc<dyn Resolve>,
    client: Arc<Client>,
}

pub(crate) fn for_client(inner: Arc<dyn Resolve>) -> Arc<dyn Resolve> {
    Arc::new(ClientResolver {
        inner,
        client: Arc::default(),
    })
}

impl Drop for ClientResolver {
    fn drop(&mut self) {
        self.client.closed.store(true, Ordering::Release);
        self.client.shutdown.notify(usize::MAX);
    }
}

impl Resolve for ClientResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        self.inner.resolve(host, port)
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        self.inner.resolve_all(host, port)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointAnswers {
        let client = self.client.clone();
        let shutdown = client.shutdown.listen();
        let answers = CLIENT.set(&client, || self.inner.resolve_endpoints(query));
        let mut active = Some((client, answers, shutdown));
        Box::pin(stream::poll_fn(move |cx| {
            let Some((client, answers, shutdown)) = active.as_mut() else {
                return Poll::Ready(None);
            };
            if Pin::new(shutdown).poll(cx).is_pending() {
                let next = CLIENT.set(client, || answers.as_mut().poll_next(cx));
                // The last owner can go away during the inner poll.
                if !client.is_closed() && !matches!(next, Poll::Ready(None)) {
                    return next;
                }
            }
            // Release the client state and any waiting registration even if
            // the caller keeps the stream. An active OS call retains its slot.
            active = None;
            Poll::Ready(None)
        }))
    }
}

pub(in crate::runtime) fn discover(mut query: EndpointQuery) -> EndpointAnswers {
    let client = CLIENT.is_set().then(|| CLIENT.with(Arc::clone));
    let host = mem::take(&mut query.host);
    let port = query.port;
    let end = query.deadline;
    #[cfg(test)]
    let gate = tests::gate();
    let lookup = async move {
        POOL.lookup(client, host, port, end, move |host, port| {
            #[cfg(test)]
            if let Some(gate) = gate {
                tests::pause(gate);
            }
            lookup_all((host, port))
        })
        .await
    };
    system_list_answers(lookup, query)
}

#[cfg(test)]
mod tests;
