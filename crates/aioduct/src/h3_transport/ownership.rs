//! Revocable senders and request-opening futures. Retained callers keep only
//! receipts after close; an in-progress poll stays registered through handoff.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use crate::{AioductError, HttpProtocolError};

type Cause = HttpProtocolError;

#[derive(Clone, Default)]
pub(super) struct RequestOwners(Arc<Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    next_id: u64,
    cause: Option<Cause>,
    owners: HashMap<u64, Weak<dyn Revoke>>,
}

trait Revoke: Send + Sync {
    fn revoke(&self, cause: Cause);
}

impl RequestOwners {
    fn register<T: Send + 'static>(&self, value: T) -> Arc<Record<T>> {
        let record = Arc::new(Record(Mutex::new(State {
            owner: Some(Owner {
                value: Some(value),
                registration: None,
            }),
            cause: None,
            waiter: None,
        })));
        let cause = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let id = loop {
                let id = registry.next_id;
                registry.next_id = id.wrapping_add(1);
                if !registry.owners.contains_key(&id) {
                    break id;
                }
            };
            if let Some(owner) = record
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .owner
                .as_mut()
            {
                owner.registration = Some(Registration {
                    registry: self.clone(),
                    id,
                });
            }
            let erased: Arc<dyn Revoke> = record.clone();
            registry.owners.insert(id, Arc::downgrade(&erased));
            registry.cause.clone()
        };
        // A racing/late registration is destroyed outside the registry lock.
        // Its guard remains present until the actual destructor has returned.
        if let Some(cause) = cause {
            record.revoke(cause);
        }
        record
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn sender(&self, sender: super::H3SendRequest) -> Sender {
        Sender(OwnerSender(self.register(sender)))
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn sender_handle<T: Send + 'static>(&self, sender: T) -> OwnerSender<T> {
        OwnerSender(self.register(sender))
    }

    pub(super) fn opening<F: Future + Send + 'static>(&self, future: F) -> Opening<F> {
        Opening(self.register(Box::pin(future)))
    }

    /// Call after explicitly making QUIC terminal. No arbitrary poll, drop or
    /// waker runs with our registry/record mutex held.
    pub(super) fn close(&self, cause: Cause) {
        let (owners, cause) = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let cause = registry.cause.get_or_insert(cause).clone();
            (
                registry
                    .owners
                    .values()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>(),
                cause,
            )
        };
        for owner in owners {
            owner.revoke(cause.clone());
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn active(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .len()
    }
}

pub(super) struct Registration {
    registry: RequestOwners,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .remove(&self.id);
    }
}

struct Owner<T> {
    value: Option<T>,
    registration: Option<Registration>,
}

impl<T> Drop for Owner<T> {
    fn drop(&mut self) {
        drop(self.value.take());
        drop(self.registration.take());
    }
}

struct State<T> {
    // None can also mean that a poll/handoff/destructor is still in progress.
    owner: Option<Owner<T>>,
    cause: Option<Cause>,
    waiter: Option<Waker>,
}

struct Record<T>(Mutex<State<T>>);

impl<T: Send> Revoke for Record<T> {
    fn revoke(&self, cause: Cause) {
        let (owner, waiter) = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.cause.get_or_insert(cause);
            (state.owner.take(), state.waiter.take())
        };
        drop(owner);
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

/// Generic revocable sender slot backing [`Sender`] and zero-TLS fuzz tests.
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
pub(super) struct OwnerSender<T>(Arc<Record<T>>);

impl<T> Clone for OwnerSender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Send> OwnerSender<T> {
    pub(super) fn clone_with<R>(&self, clone: impl FnOnce(&T) -> R) -> Result<R, AioductError> {
        let state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        match state.owner.as_ref().and_then(|owner| owner.value.as_ref()) {
            Some(sender) => Ok(clone(sender)),
            None => Err(closed_error(
                state
                    .cause
                    .clone()
                    .unwrap_or_else(super::lifecycle::driver_lost),
            )),
        }
    }

    pub(super) fn is_ready_with(&self, ready: impl FnOnce(&T) -> bool) -> bool {
        self.0
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owner
            .as_ref()
            .and_then(|owner| owner.value.as_ref())
            .is_some_and(ready)
    }
}

/// Pool clones share one raw sender. The registry holds only Weak references,
/// so dropping the final pool handle still lets upstream h3 close normally.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone)]
pub(super) struct Sender(OwnerSender<super::H3SendRequest>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Sender {
    pub(super) fn clone_raw(
        &self,
        registry: &super::quinn_adapter::RequestStreamRegistry,
        context: super::quinn_adapter::RequestContext,
    ) -> Result<super::H3SendRequest, AioductError> {
        self.0
            .clone_with(|sender| registry.clone_sender(sender, context))
    }

    pub(super) fn is_ready(&self) -> bool {
        use h3::ConnectionState as _;
        self.0
            .is_ready_with(|sender| !sender.is_closing() && sender.get_conn_error().is_none())
    }
}

pub(super) struct Opening<F>(Arc<Record<Pin<Box<F>>>>);

/// The opening registration covers the synchronous handoff into the upload
/// task and response owner. Destroy its value before returning the registration.
pub(super) struct Opened<T> {
    pub(super) value: T,
    pub(super) registration: Option<Registration>,
}

struct PollGuard<'a, T: Send>(&'a Record<T>, bool);

impl<T: Send> Drop for PollGuard<'_, T> {
    fn drop(&mut self) {
        if self.1 {
            self.0.revoke(super::lifecycle::driver_lost());
        }
    }
}

impl<F: Future + Send> Future for Opening<F> {
    type Output = Result<Opened<F::Output>, AioductError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let waiter = cx.waker().clone();
        let (owner, old_waiter) = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cause) = &state.cause {
                return Poll::Ready(Err(closed_error(cause.clone())));
            }
            (state.owner.take(), state.waiter.replace(waiter))
        };
        drop(old_waiter);
        let Some(mut owner) = owner else {
            return Poll::Pending;
        };
        let mut guard = PollGuard(&self.0, true);
        let result = match owner.value.as_mut() {
            Some(future) => future.as_mut().poll(cx),
            None => Poll::Pending,
        };
        if let Poll::Ready(value) = result {
            // Even if close raced this poll, let the handoff preserve any
            // complete response already buffered by QUIC. It contains no await.
            drop(owner.value.take());
            let registration = owner.registration.take();
            guard.1 = false;
            let waiter = self
                .0
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .waiter
                .take();
            drop(waiter);
            return Poll::Ready(Ok(Opened {
                value,
                registration,
            }));
        }
        let cause = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cause) = state.cause.clone() {
                cause
            } else {
                state.owner = Some(owner);
                guard.1 = false;
                return Poll::Pending;
            }
        };
        guard.1 = false;
        drop(owner);
        Poll::Ready(Err(closed_error(cause)))
    }
}

fn closed_error(cause: Cause) -> AioductError {
    AioductError::HttpProtocol(cause)
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests;
