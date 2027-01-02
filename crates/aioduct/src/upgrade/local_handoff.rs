#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use futures_channel::oneshot;
use parking_lot::Mutex;

use super::managed::{ManagedIo, closed};
use super::{LocalBufferedIo, PendingUpgrade, RawUpgraded};
use crate::mode::LocalMode;
use crate::runtime::task_group::{CloseOnDrop, TaskGroup};

pub struct LocalUpgrade(oneshot::Sender<Claim>);

// Hyper's without_shutdown returns parts for both an ordinary EOF and a
// successful upgrade, so the driver must only retain the I/O when the
// completed response explicitly selected a tunnel.
#[derive(Clone, Default)]
pub struct LocalH1Handoff(Arc<Mutex<State>>);

#[derive(Default)]
enum State {
    #[default]
    Idle,
    AwaitingHeaders,
    DriverFinished(LocalUpgrade),
    TunnelSelected(oneshot::Receiver<Claim>),
}

impl LocalH1Handoff {
    pub fn request_started(&self) {
        let previous = std::mem::replace(&mut *self.0.lock(), State::AwaitingHeaders);
        debug_assert!(matches!(previous, State::Idle));
    }

    #[cfg(test)]
    pub fn is_idle(&self) -> bool {
        matches!(*self.0.lock(), State::Idle)
    }

    //= references/rfc/rfc9110.txt#section-15.2.2
    //# The 101 (Switching Protocols) status code indicates that the server
    //# understands and is willing to comply with the client's request, via
    //# the Upgrade header field (Section 7.8), for a change in the
    //# application protocol being used on this connection.  The server MUST
    //# generate an Upgrade header field in the response that indicates which
    //# protocol(s) will be in effect after this response.
    pub fn finish_headers(&self, tunnel: bool) -> Option<LocalUpgrade> {
        let mut state = self.0.lock();
        match (std::mem::take(&mut *state), tunnel) {
            (State::DriverFinished(upgrade), true) => Some(upgrade),
            (State::AwaitingHeaders, true) => {
                let (send, receive) = oneshot::channel();
                *state = State::TunnelSelected(receive);
                Some(LocalUpgrade(send))
            }
            (previous, _) => {
                drop(state);
                // A parked claim sender wakes the driver when these headers
                // identify an ordinary response.
                drop(previous);
                None
            }
        }
    }

    // Consume the driver's reference before waiting. If the request disappears
    // before it polls its headers, dropping its parked sender releases the I/O.
    fn driver_finished(self) -> Option<oneshot::Receiver<Claim>> {
        let mut state = self.0.lock();
        match std::mem::take(&mut *state) {
            State::TunnelSelected(receive) => Some(receive),
            State::AwaitingHeaders => {
                let (send, receive) = oneshot::channel();
                *state = State::DriverFinished(LocalUpgrade(send));
                Some(receive)
            }
            State::Idle | State::DriverFinished(_) => None,
        }
    }
}

impl LocalUpgrade {
    pub(crate) fn attach<B>(self, response: &mut crate::Response<B>, group: &TaskGroup) {
        response
            .extensions_mut()
            .remove::<hyper::upgrade::OnUpgrade>();
        response.pending_upgrade = Some(Box::new(PendingUpgrade::H1Local(
            self,
            group.close_on_drop(),
        )));
    }
}

// The shared response pipeline carries Send values. Only the claim and its
// acknowledgement cross that boundary. The driver delivers Local I/O on its
// thread.
type Destination = RefCell<Option<RawUpgraded<LocalMode>>>;
static NEXT_CLAIM_ID: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static CLAIMS: RefCell<HashMap<u64, Weak<Destination>>> = RefCell::default();
}

struct Claim {
    tag: u64,
    ready: oneshot::Sender<()>,
}

struct Waiting {
    tag: u64,
    slot: Rc<Destination>,
}

impl Waiting {
    fn new() -> Self {
        let tag = NEXT_CLAIM_ID.fetch_add(1, Ordering::Relaxed);
        let waiting = Self {
            tag,
            slot: Rc::default(),
        };
        CLAIMS.with_borrow_mut(|claims| {
            claims.insert(waiting.tag, Rc::downgrade(&waiting.slot));
        });
        waiting
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let _ = CLAIMS.try_with(|claims| {
            claims.borrow_mut().remove(&self.tag);
        });
    }
}

impl LocalUpgrade {
    pub(super) async fn claim(
        self,
        close: CloseOnDrop,
    ) -> Result<RawUpgraded<LocalMode>, crate::AioductError> {
        let waiting = Waiting::new();
        let (ready, received) = oneshot::channel();
        self.0
            .send(Claim {
                tag: waiting.tag,
                ready,
            })
            .map_err(|_| closed())?;
        received.await.map_err(|_| closed())?;
        if close.is_closing() {
            return Err(closed().into());
        }
        let mut io = waiting.slot.borrow_mut().take().ok_or_else(closed)?;
        io.close = Some(close);
        Ok(io)
    }
}

impl LocalH1Handoff {
    // TODO(#810): Replace `hyper::client::conn::http1::Parts<HyperIo<I>>` with
    // native `h1_transport` upgrade parts once Hyper HTTP/1.1 is removed.
    pub async fn deliver<I>(
        self,
        parts: hyper::client::conn::http1::Parts<crate::runtime::hyper_io::HyperIo<I>>,
    ) where
        I: crate::io::PollRead + crate::io::PollWrite + Unpin + 'static,
    {
        let Some(claims) = self.driver_finished() else {
            return;
        };
        let Ok(claim) = claims.await else {
            return;
        };
        let slot = CLAIMS.with_borrow(|claims| claims.get(&claim.tag).and_then(Weak::upgrade));
        let Some(slot) = slot else {
            return;
        };
        let (io, owner) =
            ManagedIo::new(LocalBufferedIo::new(parts.io.into_inner(), parts.read_buf));
        slot.replace(Some(RawUpgraded::<LocalMode>::from_managed(io)));
        drop(slot);
        if claim.ready.send(()).is_ok() {
            owner.await;
        }
    }
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub fn active_claims_for_fuzz() -> usize {
    CLAIMS.with_borrow(HashMap::len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finished_driver_releases_an_ordinary_or_abandoned_exchange() {
        for abandon in [false, true] {
            let connection = LocalH1Handoff::default();
            connection.request_started();
            let mut claims = connection.clone().driver_finished().unwrap();
            assert!(matches!(claims.try_recv(), Ok(None)));
            if abandon {
                drop(connection);
            } else {
                assert!(connection.finish_headers(false).is_none());
            }
            assert!(claims.try_recv().is_err());
        }
    }
}
