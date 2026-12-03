//! Order the first request byte against the driver's observation of GOAWAY.
//! Submitted streams can continue writing while the connection drains.

use event_listener::{Event, EventListener};
use h3::error::{ConnectionError, StreamError};
use parking_lot::Mutex;
use std::future::Future as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[derive(Clone)]
enum Closed {
    Goaway,
    Terminal(ConnectionError),
}

#[derive(Default)]
struct State {
    closed: Mutex<Option<Closed>>,
    changed: Event,
}

#[derive(Clone, Default)]
pub(super) struct Admission(Arc<State>);

impl Admission {
    pub(super) async fn closed(self) {
        // The driver can see GOAWAY before the pool starts its watcher.
        let listener = self.0.changed.listen();
        if self.0.closed.lock().is_some() {
            return;
        }
        listener.await;
    }

    pub(super) fn opening(&self) -> Opening {
        Opening {
            admission: self.clone(),
            listener: None,
        }
    }

    pub(super) fn drive(
        &self,
        poll: impl FnOnce() -> (Poll<ConnectionError>, bool),
    ) -> Poll<ConnectionError> {
        let mut closed = self.0.closed.lock();
        let (result, goaway) = poll();
        if closed.is_none() {
            *closed = match &result {
                Poll::Ready(cause) => Some(Closed::Terminal(cause.clone())),
                Poll::Pending if goaway => Some(Closed::Goaway),
                Poll::Pending => return result,
            };
            drop(closed);
            self.0.changed.notify(usize::MAX);
        }
        result
    }
}

pub(super) struct Opening {
    admission: Admission,
    listener: Option<EventListener>,
}

impl Opening {
    /// The action is one byte-free open or the first QUIC write poll. A waiter
    /// parked for peer credit must also wake when the control stream closes admission.
    pub(super) fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        action: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Result<Poll<T>, StreamError> {
        let state = &self.admission.0;
        let closed = state.closed.lock();
        match &*closed {
            Some(Closed::Goaway) => return Err(StreamError::RemoteClosing),
            Some(Closed::Terminal(cause)) => {
                return Err(StreamError::ConnectionError(cause.clone()));
            }
            None => {}
        }
        let result = action(cx);
        if result.is_pending() {
            let listener = self.listener.get_or_insert_with(|| state.changed.listen());
            let _ = Pin::new(listener).poll(cx);
        } else {
            self.listener = None;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[test]
    fn cancelling_parked_openings_removes_their_goaway_listeners() {
        let admission = Admission::default();
        let mut cx = Context::from_waker(Waker::noop());
        let mut park = |op: &mut Opening| {
            assert!(
                op.poll(&mut cx, |_| Poll::<()>::Pending)
                    .unwrap()
                    .is_pending()
            );
        };
        let mut survivor = admission.opening();
        park(&mut survivor);
        for _ in 0..32 {
            let mut cancelled = admission.opening();
            park(&mut cancelled);
            park(&mut cancelled);
            assert_eq!(admission.0.changed.total_listeners(), 2);
            drop(cancelled);
            assert_eq!(admission.0.changed.total_listeners(), 1);
        }
        assert!(admission.drive(|| (Poll::Pending, true)).is_pending());
        assert!(matches!(
            survivor.poll(&mut cx, |_| -> Poll<()> { panic!("write after GOAWAY") }),
            Err(StreamError::RemoteClosing)
        ));
        drop(survivor);
        assert_eq!(admission.0.changed.total_listeners(), 0);
    }
}
