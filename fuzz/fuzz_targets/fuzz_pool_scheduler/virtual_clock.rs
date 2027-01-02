use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use aioduct::runtime::RuntimeCompletion;
use aioduct::{AioductError, MonoTime, SendMode};

pub(crate) struct TimerEntry {
    waker: Waker,
    fired: bool,
}

pub(crate) struct VirtualClockState {
    pub(crate) now: MonoTime,
    next_id: u64,
    timers: BTreeMap<(MonoTime, u64), TimerEntry>,
}

impl VirtualClockState {
    fn new() -> Self {
        Self {
            now: MonoTime::ZERO,
            next_id: 1,
            timers: BTreeMap::new(),
        }
    }

    pub(crate) fn advance(&mut self, delta: Duration) {
        if let Some(next) = self.now.checked_add(delta) {
            self.now = next;
        }
        self.fire_due();
    }

    fn fire_due(&mut self) {
        let now = self.now;
        let due_keys: Vec<_> = self
            .timers
            .range(..=(now, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for key in due_keys {
            if let Some(entry) = self.timers.get_mut(&key)
                && !entry.fired
            {
                entry.fired = true;
                entry.waker.wake_by_ref();
            }
        }
    }

    fn next_deadline(&self) -> Option<MonoTime> {
        self.timers
            .iter()
            .find(|(_, e)| !e.fired)
            .map(|((at, _), _)| *at)
    }

    pub(crate) fn active_timers(&self) -> usize {
        self.timers.len()
    }
}

thread_local! {
    static TCP_WAIT_CLOCK: RefCell<Option<Rc<RefCell<VirtualClockState>>>> =
        const { RefCell::new(None) };
}

fn current_clock() -> Rc<RefCell<VirtualClockState>> {
    TCP_WAIT_CLOCK.with(|slot| {
        if let Some(clock) = slot.borrow().as_ref() {
            Rc::clone(clock)
        } else {
            let clock = Rc::new(RefCell::new(VirtualClockState::new()));
            *slot.borrow_mut() = Some(Rc::clone(&clock));
            clock
        }
    })
}

pub(crate) fn reset_virtual_clock() -> Rc<RefCell<VirtualClockState>> {
    let clock = Rc::new(RefCell::new(VirtualClockState::new()));
    TCP_WAIT_CLOCK.with(|slot| {
        *slot.borrow_mut() = Some(Rc::clone(&clock));
    });
    clock
}

pub(crate) struct FuzzSleep {
    clock: Rc<RefCell<VirtualClockState>>,
    deadline: MonoTime,
    id: Option<u64>,
}

// SAFETY: `FuzzRuntime` is strictly single-threaded and only driven inside
// `run_tcp_wait_and_race_sequence`; `FuzzSleep` is never sent across threads.
unsafe impl Send for FuzzSleep {}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.deadline;
        let current_id = self.id;
        let mut state = self.clock.borrow_mut();
        if state.now >= deadline {
            if let Some(id) = current_id {
                state.timers.remove(&(deadline, id));
                drop(state);
                self.id = None;
            }
            return Poll::Ready(());
        }
        let id = match current_id {
            Some(id) => id,
            None => {
                let id = state.next_id;
                state.next_id = state.next_id.saturating_add(1);
                id
            }
        };
        state.timers.insert(
            (deadline, id),
            TimerEntry {
                waker: cx.waker().clone(),
                fired: false,
            },
        );
        drop(state);
        self.id = Some(id);
        Poll::Pending
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.clock.borrow_mut().timers.remove(&(self.deadline, id));
        }
    }
}

pub(crate) struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> MonoTime {
        current_clock().borrow().now
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let clock = current_clock();
        let deadline = clock.borrow().now.saturating_add(duration);
        FuzzSleep {
            clock,
            deadline,
            id: None,
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        FuzzSleep {
            clock: current_clock(),
            deadline,
            id: None,
        }
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let clock = current_clock();
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..256 {
            if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
                return Ok(output);
            }
            let next = clock.borrow().next_deadline();
            if let Some(at) = next {
                let mut state = clock.borrow_mut();
                if at > state.now {
                    state.now = at;
                }
                state.fire_due();
            } else {
                break;
            }
        }
        Err(AioductError::Timeout)
    }
}

pub(crate) fn poll_noop<F: Future + ?Sized>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}
