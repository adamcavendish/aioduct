//! Cancellation and disposal of the tasks belonging to one HTTP transport.
//!
//! A drained group proves that its registered futures have been destroyed. It
//! does not prove disposal of I/O transferred to an upgrade or an external owner.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures_channel::oneshot;
use pin_project_lite::pin_project;

#[derive(Clone, Default)]
pub(crate) struct TaskGroup(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    closing: Option<CloseReason>,
    transport: Option<super::transport::TransportControl>,
    h2_driver: Option<Arc<H2DriverState>>,
    next_id: u64,
    tasks: HashMap<u64, Option<oneshot::Sender<CloseReason>>>,
    observers: HashMap<u64, oneshot::Sender<()>>,
}

const PEER_SETTINGS_PENDING: u8 = 0;
const PEER_SETTINGS_CONNECT_DISABLED: u8 = 1;
const PEER_SETTINGS_CONNECT_ENABLED: u8 = 2;
const PEER_SETTINGS_CONNECT_INVALID: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerConnectProtocolState {
    Pending,
    Disabled,
    Enabled,
    Invalid,
}

/// Hyper's socket task can drop TCP before its dispatcher reports the peer's
/// terminal error. Allow that dispatcher to finish publishing its result first.
#[derive(Default)]
pub(crate) struct H2DriverState {
    // The read side can see GOAWAY long before the dispatcher exits. Only
    // the dispatcher's terminal result is evidence for request recovery.
    draining: AtomicBool,
    admission_changed: event_listener::Event,
    peer_settings: AtomicU8,
    peer_settings_changed: event_listener::Event,
    goaway: std::sync::OnceLock<bool>,
    finished: event_listener::Event,
}

impl H2DriverState {
    pub(crate) fn stop_admission(&self) {
        self.draining.store(true, Ordering::Release);
        self.admission_changed.notify(usize::MAX);
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub(crate) async fn admission_closed(&self) {
        let listener = self.admission_changed.listen();
        if !self.is_draining() {
            listener.await;
        }
    }

    pub(crate) fn record_peer_settings(
        &self,
        enable_connect_protocol: Option<bool>,
        invalid: bool,
    ) {
        let _ = self
            .peer_settings
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let next = if invalid {
                    PEER_SETTINGS_CONNECT_INVALID
                } else {
                    match (current, enable_connect_protocol) {
                        (PEER_SETTINGS_CONNECT_INVALID, _) => PEER_SETTINGS_CONNECT_INVALID,
                        (_, Some(true)) => PEER_SETTINGS_CONNECT_ENABLED,
                        (PEER_SETTINGS_CONNECT_ENABLED, Some(false)) => {
                            PEER_SETTINGS_CONNECT_INVALID
                        }
                        (PEER_SETTINGS_PENDING, Some(false) | None) => {
                            PEER_SETTINGS_CONNECT_DISABLED
                        }
                        (other, _) => other,
                    }
                };
                Some(next)
            });
        self.peer_settings_changed.notify(usize::MAX);
    }

    pub(crate) fn peer_connect_protocol_state(&self) -> PeerConnectProtocolState {
        match self.peer_settings.load(Ordering::Acquire) {
            PEER_SETTINGS_CONNECT_DISABLED => PeerConnectProtocolState::Disabled,
            PEER_SETTINGS_CONNECT_ENABLED => PeerConnectProtocolState::Enabled,
            PEER_SETTINGS_CONNECT_INVALID => PeerConnectProtocolState::Invalid,
            _ => PeerConnectProtocolState::Pending,
        }
    }

    pub(crate) async fn wait_peer_connect_protocol(&self) -> PeerConnectProtocolState {
        loop {
            let state = self.peer_connect_protocol_state();
            if state != PeerConnectProtocolState::Pending || self.goaway.get().is_some() {
                return state;
            }
            let listener = self.peer_settings_changed.listen();
            let state = self.peer_connect_protocol_state();
            if state != PeerConnectProtocolState::Pending || self.goaway.get().is_some() {
                return state;
            }
            listener.await;
        }
    }

    pub(crate) fn remote_goaway(&self) -> bool {
        self.goaway.get() == Some(&true)
    }

    pub(crate) async fn wait(&self) {
        if self.goaway.get().is_none() {
            let finished = self.finished.listen();
            if self.goaway.get().is_none() {
                finished.await;
            }
        }
    }

    fn finish(&self, goaway: bool) {
        if self.goaway.set(goaway).is_ok() {
            self.finished.notify(usize::MAX);
            self.peer_settings_changed.notify(usize::MAX);
        }
    }
}

pub(crate) struct H2DriverGuard(Arc<H2DriverState>);

impl H2DriverGuard {
    pub(crate) fn state(&self) -> Arc<H2DriverState> {
        self.0.clone()
    }

    pub(crate) fn finish(self, goaway: bool) {
        self.0.finish(goaway);
    }
}

impl Drop for H2DriverGuard {
    fn drop(&mut self) {
        self.0.finish(false);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseReason {
    Cancelled,
    PoolRetirement,
    H2SocketEnded,
}

impl State {
    fn next_id(&mut self) -> u64 {
        loop {
            let id = self.next_id;
            self.next_id = id.wrapping_add(1);
            // IDs only address live registrations. Once a guard removes one,
            // no delayed callback refers to its ID; channel delivery owns its
            // receiver directly. Even wraparound cannot alias a live guard.
            if !self.tasks.contains_key(&id) && !self.observers.contains_key(&id) {
                return id;
            }
        }
    }
}

impl TaskGroup {
    pub(crate) fn register_h2_driver(&self) -> H2DriverGuard {
        let exit = Arc::<H2DriverState>::default();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).h2_driver = Some(exit.clone());
        H2DriverGuard(exit)
    }

    pub(crate) fn h2_driver(&self) -> Option<Arc<H2DriverState>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .h2_driver
            .clone()
    }

    /// Register before handing the future to a runtime. A rejected future is
    /// destroyed synchronously, outside the group lock. Hyper creates child
    /// tasks from registered parents, which remain charged during this handoff.
    pub(crate) fn track<F: Future<Output = ()>>(&self, future: F) -> Option<GroupTask<F>> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if state.closing.is_some() {
            drop(state);
            drop(future);
            return None;
        }
        let id = state.next_id();
        let (cancel, cancelled) = oneshot::channel();
        state.tasks.insert(id, Some(cancel));
        Some(GroupTask {
            future: Some(future),
            cancelled,
            h2_helper: false,
            owner: Some(TaskOwner {
                group: self.clone(),
                id,
            }),
        })
    }

    /// Bind the sole dial before handing its ticket to middleware. Retirement
    /// may have won between reservation start and this registration.
    pub(crate) fn bind_transport(&self, control: super::transport::TransportControl) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.closing.is_some() {
            drop(state);
            control.close();
        } else {
            debug_assert!(state.transport.is_none());
            state.transport = Some(control);
        }
    }

    /// Stop admission and request cancellation. Disposal is acknowledged by
    /// `drained`, after the futures' destructors have returned.
    pub(crate) fn close(&self) {
        self.close_with(CloseReason::Cancelled);
    }

    pub(crate) fn retire(&self) {
        self.close_with(CloseReason::PoolRetirement);
    }

    pub(crate) fn h2_socket_ended(&self) {
        self.close_with(CloseReason::H2SocketEnded);
    }

    fn close_with(&self, reason: CloseReason) {
        let (tasks, observers, transport, reason) = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            let reason = *state.closing.get_or_insert(reason);
            let tasks: Vec<_> = state.tasks.values_mut().filter_map(Option::take).collect();
            let observers = if state.tasks.is_empty() {
                std::mem::take(&mut state.observers)
            } else {
                HashMap::new()
            };
            (tasks, observers, state.transport.take(), reason)
        };
        // Sending may invoke arbitrary wakers. Never do that under our lock.
        if let Some(transport) = transport {
            transport.close();
        }
        for task in tasks {
            let _ = task.send(reason);
        }
        for observer in observers.into_values() {
            let _ = observer.send(());
        }
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.close_reason().is_some()
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
    pub(crate) fn retired_by_pool(&self) -> bool {
        self.close_reason() == Some(CloseReason::PoolRetirement)
    }

    fn close_reason(&self) -> Option<CloseReason> {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .closing
    }

    pub(crate) async fn drained(&self) {
        let (receiver, _registration) = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            if state.closing.is_some() && state.tasks.is_empty() {
                return;
            }
            let id = state.next_id();
            let (sender, receiver) = oneshot::channel();
            state.observers.insert(id, sender);
            (
                receiver,
                Observer {
                    group: self.clone(),
                    id,
                },
            )
        };
        let _ = receiver.await;
    }

    pub(crate) fn executor<E>(&self, inner: E) -> GroupExecutor<E> {
        GroupExecutor {
            group: self.clone(),
            inner,
        }
    }

    /// Cancel tasks spawned during a handshake if its caller disappears.
    pub(crate) fn close_on_drop(&self) -> CloseOnDrop {
        CloseOnDrop(Some(self.clone()))
    }
}

pub(crate) struct CloseOnDrop(Option<TaskGroup>);

impl CloseOnDrop {
    pub(crate) fn is_closing(&self) -> bool {
        self.0.as_ref().is_none_or(TaskGroup::is_closing)
    }

    pub(crate) fn disarm(mut self) {
        self.0.take();
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(group) = self.0.take() {
            group.close();
        }
    }
}

struct TaskOwner {
    group: TaskGroup,
    id: u64,
}

impl Drop for TaskOwner {
    fn drop(&mut self) {
        let (task, observers) = {
            let mut state = self
                .group
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let task = state.tasks.remove(&self.id);
            let observers = if state.closing.is_some() && state.tasks.is_empty() {
                std::mem::take(&mut state.observers)
            } else {
                HashMap::new()
            };
            (task, observers)
        };
        drop(task);
        for observer in observers.into_values() {
            let _ = observer.send(());
        }
    }
}

struct Observer {
    group: TaskGroup,
    id: u64,
}

impl Drop for Observer {
    fn drop(&mut self) {
        let sender = self
            .group
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .observers
            .remove(&self.id);
        drop(sender);
    }
}

pin_project! {
    pub(crate) struct GroupTask<F> {
        #[pin]
        future: Option<F>,
        #[pin]
        cancelled: oneshot::Receiver<CloseReason>,
        h2_helper: bool,
        owner: Option<TaskOwner>,
    }

    impl<F> PinnedDrop for GroupTask<F> {
        fn drop(this: Pin<&mut Self>) {
            let mut this = this.project();
            if this.future.is_some() {
                // A runtime can destroy an unpolled or pending task. Close its
                // siblings as well; dropping the outer driver is not enough.
                if let Some(owner) = this.owner.as_ref() { owner.group.close(); }
                this.future.set(None);
            }
            // Keep the registration until every field of F has been disposed.
            this.owner.take();
        }
    }
}

impl<F: Future<Output = ()>> Future for GroupTask<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut this = self.project();
        let Some(future) = this.future.as_mut().as_pin_mut() else {
            return Poll::Ready(());
        };
        match this.cancelled.as_mut().poll(cx) {
            Poll::Pending => {
                if future.poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
            Poll::Ready(Ok(CloseReason::H2SocketEnded)) if *this.h2_helper => {
                // The socket and dispatcher have finished. Deliver an already
                // ready stream result before dropping its Hyper callback.
                let _ = future.poll(cx);
            }
            Poll::Ready(_) => {}
        }
        this.future.set(None);
        this.owner.take();
        Poll::Ready(())
    }
}

#[derive(Clone)]
pub(crate) struct GroupExecutor<E> {
    group: TaskGroup,
    inner: E,
}

impl<E, F> hyper::rt::Executor<F> for GroupExecutor<E>
where
    F: Future<Output = ()>,
    E: hyper::rt::Executor<GroupTask<F>>,
{
    fn execute(&self, future: F) {
        if let Some(mut task) = self.group.track(future) {
            task.h2_helper = true;
            self.inner.execute(task);
        }
    }
}

#[cfg(test)]
mod tests;
