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

    #[cfg(any(test, feature = "__fuzz"))]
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
/// so dropping the final pool handle still lets the H3 driver close cleanly.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone)]
pub(super) struct Sender(OwnerSender<super::H3SendRequest>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Sender {
    pub(super) fn clone_raw(&self) -> Result<super::H3SendRequest, AioductError> {
        self.0.clone_with(Clone::clone)
    }

    pub(super) fn is_ready(&self) -> bool {
        self.0.is_ready_with(super::H3SendRequest::is_ready)
    }
}

#[cfg(any(test, feature = "__fuzz"))]
pub(super) struct Opening<F>(Arc<Record<Pin<Box<F>>>>);

/// The opening registration covers the synchronous handoff into the upload
/// task and response owner. Destroy its value before returning the registration.
#[cfg(any(test, feature = "__fuzz"))]
pub(super) struct Opened<T> {
    pub(super) value: T,
    #[cfg_attr(not(feature = "__fuzz"), allow(dead_code))]
    pub(super) registration: Option<Registration>,
}

#[cfg(any(test, feature = "__fuzz"))]
struct PollGuard<'a, T: Send>(&'a Record<T>, bool);

#[cfg(any(test, feature = "__fuzz"))]
impl<T: Send> Drop for PollGuard<'_, T> {
    fn drop(&mut self) {
        if self.1 {
            self.0.revoke(super::lifecycle::driver_lost());
        }
    }
}

#[cfg(any(test, feature = "__fuzz"))]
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

/// Mode-polymorphic revocable registry for parked HTTP/3 request openings.
///
/// Stores concrete [`OpeningEntry<B>`] records without a `dyn Revoke: Send + Sync`
/// erasure seam so `OpeningOwners<BoxBodySend>` is automatically `Send + Sync`
/// while `OpeningOwners<BoxBodyLocal>` is automatically `!Send + !Sync`, with
/// zero trait bounds on `B` and zero `unsafe`.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct OpeningOwners<B>(Arc<Mutex<OpeningRegistry<B>>>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Default for OpeningOwners<B> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(OpeningRegistry {
            next_id: 0,
            cause: None,
            owners: HashMap::new(),
        })))
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Clone for OpeningOwners<B> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningRegistry<B> {
    next_id: u64,
    cause: Option<Cause>,
    owners: HashMap<u64, Weak<OpeningRecord<B>>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct OpeningRegistration<B> {
    registry: OpeningOwners<B>,
    id: u64,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Drop for OpeningRegistration<B> {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .remove(&self.id);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningOwner<B> {
    entry: Option<OpeningEntry<B>>,
    registration: Option<OpeningRegistration<B>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Drop for OpeningOwner<B> {
    fn drop(&mut self) {
        drop(self.entry.take());
        drop(self.registration.take());
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningState<B> {
    owner: Option<OpeningOwner<B>>,
    cause: Option<Cause>,
    waiter: Option<Waker>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningRecord<B>(Mutex<OpeningState<B>>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> OpeningRecord<B> {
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

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct OpeningInit {
    pub(super) sender: Result<super::H3SendRequest, AioductError>,
    pub(super) driver: crate::quic::driver_state::Driver,
    pub(super) lease: Option<Arc<crate::pool::H3Lease>>,
    pub(super) retry: Option<crate::client::RetryDispatch>,
    pub(super) submitted_stream_id: Arc<std::sync::atomic::AtomicU64>,
    pub(super) write_progress: super::connection::WriteProgress,
    pub(super) headers_write_started: Arc<std::sync::atomic::AtomicBool>,
    pub(super) connection_owner: Sender,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
type OpenStreamFutureResult = Result<
    (
        super::connection::OpenedRequest,
        Sender,
        Option<Arc<crate::pool::H3Lease>>,
    ),
    AioductError,
>;

#[cfg(all(feature = "http3", feature = "rustls"))]
enum OpeningStage {
    Init(OpeningInit),
    Opening(Pin<Box<dyn Future<Output = OpenStreamFutureResult> + Send>>),
    Done,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningEntry<B> {
    upload: super::request_open::OpeningBody<B>,
    stage: OpeningStage,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) type OpenedStream<B> = (
    super::connection::OpenedRequest,
    B,
    Sender,
    Option<Arc<crate::pool::H3Lease>>,
);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> OpeningEntry<B> {
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<Result<OpenedStream<B>, AioductError>> {
        loop {
            match std::mem::replace(&mut self.stage, OpeningStage::Done) {
                OpeningStage::Init(init) => {
                    let sender = match init.sender {
                        Ok(sender) => sender,
                        Err(err) => return Poll::Ready(Err(err)),
                    };
                    // Encode and validate against the peer's
                    // SETTINGS_MAX_FIELD_SECTION_SIZE BEFORE opening a QUIC
                    // stream so oversized headers never consume a QUIC stream
                    // ID or H3Lease slot (RFC 9114 §4.2.2).
                    let (wire_frame, method) = {
                        let Some(head) = self.upload.head() else {
                            self.upload.discard();
                            return Poll::Ready(Err(AioductError::HttpProtocol(
                                HttpProtocolError::Http3Stream {
                                    code: None,
                                    message: "HTTP/3 request head already consumed during opening"
                                        .to_owned(),
                                },
                            )));
                        };
                        match crate::h3_proto::headers::encode_validated_request_headers(
                            &head.method,
                            &head.uri,
                            &head.headers,
                            sender.peer_max_field_section_size(),
                        ) {
                            Ok(wire_frame) => (wire_frame, head.method.clone()),
                            Err(err) => {
                                self.upload.discard();
                                return Poll::Ready(Err(err));
                            }
                        }
                    };
                    let driver = init.driver;
                    let lease = init.lease;
                    let retry = init.retry;
                    let submitted_stream_id = init.submitted_stream_id;
                    let write_progress = init.write_progress;
                    let headers_write_started = init.headers_write_started;
                    let connection_owner = init.connection_owner;
                    let open = Box::pin(async move {
                        let opened = match super::lifecycle::until_driver_ends(
                            &driver,
                            sender.open_request(
                                wire_frame,
                                method,
                                lease.clone(),
                                retry,
                                Some(submitted_stream_id),
                                Some(write_progress),
                                Some(headers_write_started),
                            ),
                        )
                        .await
                        {
                            Ok(Ok(opened)) => opened,
                            Ok(Err(rejection)) => return Err(rejection.into_error()),
                            Err(outcome) => {
                                let cause = sender.resolve_driver_termination(outcome);
                                return Err(AioductError::HttpProtocol(cause));
                            }
                        };
                        Ok((opened, connection_owner, lease))
                    });
                    self.stage = OpeningStage::Opening(open);
                }
                OpeningStage::Opening(mut open) => match open.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.stage = OpeningStage::Opening(open);
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok((opened, connection_owner, lease))) => {
                        let Some(body) = self.upload.take_body() else {
                            return Poll::Ready(Err(AioductError::HttpProtocol(
                                HttpProtocolError::Http3Stream {
                                    code: None,
                                    message: "HTTP/3 request body already consumed during opening"
                                        .to_owned(),
                                },
                            )));
                        };
                        return Poll::Ready(Ok((opened, body, connection_owner, lease)));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                },
                OpeningStage::Done => {
                    return Poll::Ready(Err(AioductError::HttpProtocol(
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "HTTP/3 request opening polled after completion".to_owned(),
                        },
                    )));
                }
            }
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct OpeningHandle<B>(Arc<OpeningRecord<B>>);

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct OpeningOpened<B> {
    pub(super) value: Result<OpenedStream<B>, AioductError>,
    pub(super) registration: Option<OpeningRegistration<B>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct OpeningPollGuard<'a, B>(&'a OpeningRecord<B>, bool);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Drop for OpeningPollGuard<'_, B> {
    fn drop(&mut self) {
        if self.1 {
            self.0.revoke(super::lifecycle::driver_lost());
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> OpeningHandle<B> {
    /// Discard the upload body without returning it and dispose any in-flight
    /// QUIC stream handles when `write_timeout` expires during HEADERS write.
    pub(super) fn cancel_for_write_timeout(&self) {
        let (owner, waiter) = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            (state.owner.take(), state.waiter.take())
        };
        if let Some(mut owner) = owner {
            if let Some(entry) = owner.entry.as_mut() {
                entry.upload.discard();
            }
            drop(owner);
        }
        drop(waiter);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Future for OpeningHandle<B> {
    type Output = Result<OpeningOpened<B>, AioductError>;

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
        let mut guard = OpeningPollGuard(&self.0, true);
        let result = match owner.entry.as_mut() {
            Some(entry) => entry.poll_open(cx),
            None => Poll::Pending,
        };
        if let Poll::Ready(value) = result {
            // Even if close raced this poll, let the handoff preserve any
            // complete response already buffered by QUIC. It contains no await.
            drop(owner.entry.take());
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
            return Poll::Ready(Ok(OpeningOpened {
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

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> OpeningOwners<B> {
    pub(super) fn open(
        &self,
        upload: super::request_open::OpeningBody<B>,
        init: OpeningInit,
    ) -> OpeningHandle<B> {
        let record = Arc::new(OpeningRecord(Mutex::new(OpeningState {
            owner: Some(OpeningOwner {
                entry: Some(OpeningEntry {
                    upload,
                    stage: OpeningStage::Init(init),
                }),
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
                owner.registration = Some(OpeningRegistration {
                    registry: self.clone(),
                    id,
                });
            }
            registry.owners.insert(id, Arc::downgrade(&record));
            registry.cause.clone()
        };
        if let Some(cause) = cause {
            record.revoke(cause);
        }
        OpeningHandle(record)
    }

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

    #[cfg(test)]
    pub(super) fn active(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .len()
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests;
