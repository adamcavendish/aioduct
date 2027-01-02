use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use aioduct::error::AioductError;
use aioduct::mode::{LocalMode, SendMode};
use aioduct::runtime::{MonoTime, RuntimeCompletion, RuntimeLocal, RuntimePoll};

const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;
const MAX_DRAIN_ITERS: usize = 512;

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()>>>;

struct FuzzClockState {
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
    never_timers: usize,
    send_tasks: VecDeque<BoxSendTask>,
    local_tasks: VecDeque<BoxLocalTask>,
    send_spawns: usize,
    local_spawns: usize,
}

thread_local! {
    static FUZZ_CLOCK: RefCell<Option<FuzzClockState>> = const { RefCell::new(None) };
}

pub(crate) struct ClockGuard {
    previous: Option<FuzzClockState>,
}

impl ClockGuard {
    pub(crate) fn enter() -> Self {
        let fresh = FuzzClockState {
            elapsed_ns: 0,
            next_timer_id: 0,
            timers: BTreeMap::new(),
            never_timers: 0,
            send_tasks: VecDeque::new(),
            local_tasks: VecDeque::new(),
            send_spawns: 0,
            local_spawns: 0,
        };
        let previous = FUZZ_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
    }

    pub(crate) fn advance(&self, delta_ns: u64) {
        let wakers = FUZZ_CLOCK.with(|slot| {
            let mut wakers = Vec::new();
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
                        wakers.push(waker);
                    }
                }
            }
            wakers
        });
        for waker in wakers {
            waker.wake();
        }
    }

    pub(crate) fn pending_timers(&self) -> usize {
        FUZZ_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .map_or(0, |state| state.timers.len() + state.never_timers)
        })
    }

    pub(crate) fn pending_tasks(&self) -> usize {
        FUZZ_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .map_or(0, |state| state.send_tasks.len() + state.local_tasks.len())
        })
    }

    pub(crate) fn send_spawns(&self) -> usize {
        FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.send_spawns))
    }

    pub(crate) fn local_spawns(&self) -> usize {
        FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.local_spawns))
    }

    pub(crate) fn poll_tasks_once(&self) {
        let (send_batch, local_batch) = FUZZ_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return (VecDeque::new(), VecDeque::new());
            };
            (
                std::mem::take(&mut state.send_tasks),
                std::mem::take(&mut state.local_tasks),
            )
        });
        let mut cx = Context::from_waker(Waker::noop());
        let mut keep_send = VecDeque::new();
        for mut task in send_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_send.push_back(task);
            }
        }
        let mut keep_local = VecDeque::new();
        for mut task in local_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_local.push_back(task);
            }
        }
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                let new_send = std::mem::take(&mut state.send_tasks);
                state.send_tasks = keep_send;
                state.send_tasks.extend(new_send);
                let new_local = std::mem::take(&mut state.local_tasks);
                state.local_tasks = keep_local;
                state.local_tasks.extend(new_local);
            }
        });
    }

    pub(crate) fn drain_tasks(&self) {
        for _ in 0..MAX_DRAIN_ITERS {
            let before = self.pending_tasks();
            if before == 0 {
                break;
            }
            self.poll_tasks_once();
            if self.pending_tasks() == before {
                break;
            }
        }
    }
}

impl Drop for ClockGuard {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

pub(crate) fn fuzz_now() -> MonoTime {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return MonoTime::ZERO;
        };
        MonoTime::ZERO.saturating_add(Duration::from_nanos(state.elapsed_ns))
    })
}

fn fuzz_sleep(duration: Duration) -> FuzzSleep {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return FuzzSleep::at(0);
        };
        let Ok(delta_ns) = u64::try_from(duration.as_nanos()) else {
            return FuzzSleep::never();
        };
        match state.elapsed_ns.checked_add(delta_ns) {
            Some(deadline_ns) if deadline_ns <= MAX_VIRTUAL_ELAPSED_NS => {
                FuzzSleep::at(deadline_ns)
            }
            _ => FuzzSleep::never(),
        }
    })
}

fn fuzz_sleep_until(deadline: MonoTime) -> FuzzSleep {
    fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
}

#[derive(Clone, Copy)]
enum SleepTarget {
    At(u64),
    Never,
}

pub(crate) struct FuzzSleep {
    target: SleepTarget,
    registered_id: Option<u64>,
    registered_never: bool,
}

impl FuzzSleep {
    fn at(deadline_ns: u64) -> Self {
        Self {
            target: SleepTarget::At(deadline_ns),
            registered_id: None,
            registered_never: false,
        }
    }

    fn never() -> Self {
        Self {
            target: SleepTarget::Never,
            registered_id: None,
            registered_never: false,
        }
    }
}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        FUZZ_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Poll::Ready(());
            };
            match this.target {
                SleepTarget::At(deadline_ns) => {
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
                }
                SleepTarget::Never => {
                    if !this.registered_never {
                        this.registered_never = true;
                        state.never_timers = state.never_timers.saturating_add(1);
                    }
                    Poll::Pending
                }
            }
        })
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                match self.target {
                    SleepTarget::At(deadline_ns) => {
                        if let Some(id) = self.registered_id.take() {
                            state.timers.remove(&(deadline_ns, id));
                        }
                    }
                    SleepTarget::Never => {
                        if self.registered_never {
                            self.registered_never = false;
                            state.never_timers = state.never_timers.saturating_sub(1);
                        }
                    }
                }
            }
        });
    }
}

pub(crate) struct FuzzSendRuntime;

impl RuntimeCompletion for FuzzSendRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> MonoTime {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        fuzz_sleep_until(deadline)
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimePoll for FuzzSendRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.send_spawns = state.send_spawns.saturating_add(1);
                state.send_tasks.push_back(Box::pin(future));
            }
        });
    }
}

pub(crate) struct FuzzLocalRuntime;

impl RuntimeCompletion for FuzzLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FuzzSleep;

    fn now() -> MonoTime {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        fuzz_sleep_until(deadline)
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz local runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimeLocal for FuzzLocalRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.local_spawns = state.local_spawns.saturating_add(1);
                state.local_tasks.push_back(Box::pin(future));
            }
        });
    }
}

pub(crate) fn poll_ready_fut<F: Future>(future: F) -> Option<F::Output> {
    let mut fut = pin!(future);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => Some(out),
        Poll::Pending => None,
    }
}
