//! A discovery deadline can expire while the OS is still resolving a name.
//! Keep these calls off both runtime workers and the shared blocking executor.

mod pool;

use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use event_listener::{Event, EventListener};
use futures_core::Stream;
use pin_project_lite::pin_project;
use scoped_tls::scoped_thread_local;

use super::{EndpointPlan, EndpointQuery, Resolve, ResolvePlan, ResolveRequest, lookup_all};
use crate::AioductError;
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::runtime::endpoint_resolution::system_list_answers;
use crate::runtime::resolve_plan::{EndpointStream, remaining_timeout};
use crate::runtime::{EndpointAnswer, RuntimeCompletion, ServiceBindingPlan, ServiceBindingQuery};
use pool::Pool;

static POOL: LazyLock<Arc<Pool>> = LazyLock::new(|| Arc::new(Pool::default()));

// The public query carries DNS data, not an engine handle. Built-in combinators
// can construct a nested stream either synchronously or on a later poll. Scope
// each call separately so a Send stream can also migrate between executors.
scoped_thread_local!(static CLIENT: Arc<Client>);

#[derive(Default)]
pub(in crate::runtime) struct Client {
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
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::delegate(self.inner.clone(), request)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        EndpointPlan::client_scoped(self.client.clone(), self.inner.clone(), query)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        ServiceBindingPlan::delegate(self.inner.clone(), query)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, token: crate::runtime::ResolveInternalToken) -> bool {
        self.inner.__supports_service_binding(token)
    }

    #[cfg(feature = "rustls")]
    fn __is_resolve_pre_query_protected(
        &self,
        request: &ResolveRequest,
        token: crate::runtime::ResolveInternalToken,
    ) -> Option<bool> {
        self.inner.__is_resolve_pre_query_protected(request, token)
    }

    #[cfg(feature = "rustls")]
    fn __is_service_binding_pre_query_protected(
        &self,
        query: &ServiceBindingQuery,
        token: crate::runtime::ResolveInternalToken,
    ) -> Option<bool> {
        self.inner
            .__is_service_binding_pre_query_protected(query, token)
    }

    #[cfg(feature = "rustls")]
    fn __origin_resolves_directly(
        &self,
        origin_host: &str,
        dns_target: &str,
        token: crate::runtime::ResolveInternalToken,
    ) -> bool {
        self.inner
            .__origin_resolves_directly(origin_host, dns_target, token)
    }
}

pin_project! {
    struct ClientScopedActive<R: RuntimeCompletion> {
        client: Arc<Client>,
        answers: EndpointStream<R>,
        #[pin]
        shutdown: EventListener,
    }
}

pin_project! {
    #[project = ClientScopedStreamProj]
    pub(in crate::runtime) enum ClientScopedStream<R: RuntimeCompletion> {
        Lazy {
            client: Arc<Client>,
            inner: Option<Arc<dyn Resolve>>,
            query: Option<EndpointQuery>,
            outer_deadline: Option<(MonoClock, MonoTime)>,
        },
        Active {
            #[pin]
            active: ClientScopedActive<R>,
        },
        Done,
    }
}

impl<R: RuntimeCompletion> ClientScopedStream<R> {
    pub(in crate::runtime) fn new(
        client: Arc<Client>,
        inner: Arc<dyn Resolve>,
        query: EndpointQuery,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    ) -> Self {
        Self::Lazy {
            client,
            inner: Some(inner),
            query: Some(query),
            outer_deadline,
        }
    }
}

impl<R: RuntimeCompletion> Stream for ClientScopedStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let ClientScopedStreamProj::Lazy {
            client,
            inner,
            query,
            outer_deadline,
        } = self.as_mut().project()
        {
            // Register the shutdown listener before checking `is_closed` so a
            // concurrent drop of the last `ClientResolver` cannot miss wake-up.
            let shutdown = client.shutdown.listen();
            if client.is_closed() {
                self.set(Self::Done);
                return Poll::Ready(None);
            }
            let (Some(inner), Some(mut query)) = (inner.take(), query.take()) else {
                self.set(Self::Done);
                return Poll::Ready(None);
            };
            let client = client.clone();
            let outer_deadline = *outer_deadline;
            query.timeout = remaining_timeout(query.timeout, outer_deadline);
            if query.timeout == Some(Duration::ZERO) {
                self.set(Self::Done);
                return Poll::Ready(Some(Err(AioductError::Timeout)));
            }
            let inner_timeout = query.timeout;
            let answers = CLIENT.set(&client, || {
                EndpointStream::new_with_deadline(
                    inner
                        .resolve_endpoints(query)
                        .with_timeout(inner_timeout)
                        .kind,
                    outer_deadline,
                )
            });
            self.set(Self::Active {
                active: ClientScopedActive {
                    client,
                    answers,
                    shutdown,
                },
            });
        }

        if let ClientScopedStreamProj::Active { active } = self.as_mut().project() {
            let active = active.project();
            if !active.client.is_closed() && active.shutdown.poll(cx).is_pending() {
                let next = CLIENT.set(active.client, || Pin::new(active.answers).poll_next(cx));
                // The last owner can go away during the inner poll.
                if !active.client.is_closed() && !matches!(next, Poll::Ready(None)) {
                    return next;
                }
            }
        }

        // Release the client state and any waiting registration even if
        // the caller keeps the stream. An active OS call retains its slot.
        self.set(Self::Done);
        Poll::Ready(None)
    }
}

pub(in crate::runtime) fn discover(mut query: EndpointQuery) -> EndpointPlan {
    let client = CLIENT.is_set().then(|| CLIENT.with(Arc::clone));
    let host = mem::take(&mut query.host);
    let port = query.port;
    #[cfg(test)]
    let gate = tests::gate();
    let lookup = async move {
        POOL.lookup(client, host, port, move |host, port| {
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
