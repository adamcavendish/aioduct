use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use aioduct::error::AioductError;
use aioduct::mode::SendMode;
use aioduct::runtime::{MonoTime, Resolve, RuntimeCompletion, RuntimePoll};

const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;
const MAX_POLL_STEPS: usize = 128;

struct VirtualClockState {
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
}

thread_local! {
    static VIRTUAL_CLOCK: RefCell<Option<VirtualClockState>> = const { RefCell::new(None) };
}

pub(crate) struct VirtualClockGuard {
    previous: Option<VirtualClockState>,
}

impl VirtualClockGuard {
    pub(crate) fn enter() -> Self {
        let fresh = VirtualClockState {
            elapsed_ns: 0,
            next_timer_id: 0,
            timers: BTreeMap::new(),
        };
        let previous = VIRTUAL_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
    }

    pub(crate) fn advance_ns(&self, delta_ns: u64) {
        let wakers = VIRTUAL_CLOCK.with(|slot| {
            let mut out = Vec::new();
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.elapsed_ns = state
                    .elapsed_ns
                    .saturating_add(delta_ns)
                    .min(MAX_VIRTUAL_ELAPSED_NS);
                let now_ns = state.elapsed_ns;
                while let Some((&(deadline_ns, id), _)) = state.timers.first_key_value() {
                    if deadline_ns > now_ns {
                        break;
                    }
                    if let Some(waker) = state.timers.remove(&(deadline_ns, id)) {
                        out.push(waker);
                    }
                }
            }
            out
        });
        for waker in wakers {
            waker.wake();
        }
    }

    pub(crate) fn next_timer_deadline_ns(&self) -> Option<u64> {
        VIRTUAL_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|state| state.timers.first_key_value().map(|((d, _), _)| *d))
        })
    }

    pub(crate) fn now_ns(&self) -> u64 {
        VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.elapsed_ns))
    }

    pub(crate) fn pending_timers(&self) -> usize {
        VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.timers.len()))
    }
}

impl Drop for VirtualClockGuard {
    fn drop(&mut self) {
        VIRTUAL_CLOCK.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

pub(crate) fn virtual_now() -> MonoTime {
    VIRTUAL_CLOCK.with(|slot| {
        slot.borrow().as_ref().map_or(MonoTime::ZERO, |state| {
            MonoTime::ZERO.saturating_add(Duration::from_nanos(state.elapsed_ns))
        })
    })
}

pub(crate) struct VirtualSleep {
    deadline_ns: Option<u64>,
    registered_id: Option<u64>,
}

impl Future for VirtualSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let Some(deadline_ns) = this.deadline_ns else {
            return Poll::Pending;
        };
        VIRTUAL_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Poll::Ready(());
            };
            if state.elapsed_ns >= deadline_ns {
                if let Some(id) = this.registered_id.take() {
                    state.timers.remove(&(deadline_ns, id));
                }
                return Poll::Ready(());
            }
            let id = match this.registered_id {
                Some(id) => id,
                None => {
                    let id = state.next_timer_id;
                    state.next_timer_id = state.next_timer_id.wrapping_add(1);
                    this.registered_id = Some(id);
                    id
                }
            };
            state.timers.insert((deadline_ns, id), cx.waker().clone());
            Poll::Pending
        })
    }
}

impl Drop for VirtualSleep {
    fn drop(&mut self) {
        if let (Some(deadline_ns), Some(id)) = (self.deadline_ns, self.registered_id.take()) {
            VIRTUAL_CLOCK.with(|slot| {
                if let Some(state) = slot.borrow_mut().as_mut() {
                    state.timers.remove(&(deadline_ns, id));
                }
            });
        }
    }
}

pub(crate) struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = VirtualSleep;

    fn now() -> MonoTime {
        virtual_now()
    }

    fn system_time() -> SystemTime {
        let elapsed_ns =
            VIRTUAL_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |s| s.elapsed_ns));
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(1_700_000_000)
            + Duration::from_nanos(elapsed_ns)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let deadline_ns = VIRTUAL_CLOCK.with(|slot| {
            slot.borrow().as_ref().and_then(|state| {
                state
                    .elapsed_ns
                    .checked_add(delta_ns)
                    .filter(|ns| *ns <= MAX_VIRTUAL_ELAPSED_NS)
            })
        });
        VirtualSleep {
            deadline_ns,
            registered_id: None,
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        Self::sleep(deadline.saturating_duration_since(Self::now()))
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        None
    }

    fn block_on<F: Future>(fut: F) -> Result<F::Output, AioductError> {
        let clock = VirtualClockGuard::enter();
        Ok(poll_with_clock(&clock, fut))
    }
}

impl RuntimePoll for FuzzRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(_future: F) {}
}

pub(crate) fn poll_with_clock<F: Future>(clock: &VirtualClockGuard, fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
        let Some(next_ns) = clock.next_timer_deadline_ns() else {
            break;
        };
        let delta = next_ns.saturating_sub(clock.now_ns());
        clock.advance_ns(delta);
    }
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => {
            panic!("fuzz virtual runtime failed to resolve future within {MAX_POLL_STEPS} steps")
        }
    }
}
