//! Admission stays in the polling future. Only admitted work enters the pool,
//! and only the worker completing that work can give its slot back.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use futures_channel::oneshot;
use parking_lot::{Condvar, Mutex, MutexGuard};

use super::Client;

pub(super) struct Pool {
    limit: usize,
    per_client: usize,
    idle: Duration,
    state: Mutex<State>,
    work: Condvar,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new(32, 4, Duration::from_secs(30))
    }
}

#[derive(Default)]
struct State {
    workers: usize,
    active: Vec<Arc<Lookup>>,
    pending: VecDeque<Job>,
    waiting: VecDeque<Waiter>,
}

struct Lookup {
    client: Option<Arc<Client>>,
    host: String,
    port: u16,
    deadline: Option<Instant>,
}

impl Lookup {
    fn cancelled(&self) -> bool {
        self.client.as_ref().is_some_and(|c| c.is_closed())
            || self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    fn eligible(&self, active: &[Arc<Lookup>], per_client: usize) -> bool {
        let Some(client) = &self.client else {
            // Direct calls on a resolver have no shared client identity.
            return true;
        };
        let mut count = 0;
        for other in active {
            if other
                .client
                .as_ref()
                .is_some_and(|c| Arc::ptr_eq(c, client))
            {
                count += 1;
                // The OS call returns all families. A partial refresh still
                // occupies the same physical lookup as a full refresh.
                if count >= per_client
                    || (other.port == self.port && other.host.eq_ignore_ascii_case(&self.host))
                {
                    return false;
                }
            }
        }
        true
    }
}

type Operation = Box<dyn FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send>;

struct Job {
    lookup: Arc<Lookup>,
    operation: Operation,
    reply: oneshot::Sender<io::Result<Vec<SocketAddr>>>,
}

// Only the registration is queued. The future retains the operation until
// it can actually submit, so a cancelled waiter never starts a lookup.
struct Waiter {
    lookup: Arc<Lookup>,
    wake: oneshot::Sender<()>,
}

struct WaitGuard<'a> {
    pool: &'a Pool,
    lookup: Option<Arc<Lookup>>,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        let Some(lookup) = &self.lookup else { return };
        let mut state = self.pool.state.lock();
        if let Some(index) = state
            .waiting
            .iter()
            .position(|w| Arc::ptr_eq(&w.lookup, lookup))
        {
            let removed = state.waiting.remove(index);
            drop(state);
            drop(removed);
        } else {
            // Cancelled after selection, before the next poll.
            self.pool.wake_one(state);
        }
    }
}

struct Permit<'a> {
    pool: &'a Pool,
    lookup: &'a Arc<Lookup>,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock();
        state.active.retain(|key| !Arc::ptr_eq(key, self.lookup));
        self.pool.wake_one(state);
    }
}

impl Pool {
    fn new(limit: usize, per_client: usize, idle: Duration) -> Self {
        Self {
            limit,
            per_client,
            idle,
            state: Mutex::default(),
            work: Condvar::new(),
        }
    }

    pub(super) async fn lookup(
        self: &Arc<Self>,
        client: Option<Arc<Client>>,
        host: String,
        port: u16,
        deadline: Option<Instant>,
        operation: impl FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
    ) -> io::Result<Vec<SocketAddr>> {
        let (reply, result) = oneshot::channel();
        let mut job = Job {
            lookup: Arc::new(Lookup {
                client,
                host,
                port,
                deadline,
            }),
            operation: Box::new(operation),
            reply,
        };
        let mut waiting = WaitGuard {
            pool: self,
            lookup: None,
        };
        while let Some((pending, ready)) = self.submit(job)? {
            job = pending;
            if waiting.lookup.is_some() {
                // Eligibility changed between the wake and this poll.
                // Another client or name may still be able to proceed.
                self.wake_one(self.state.lock());
            } else {
                waiting.lookup = Some(job.lookup.clone());
            }
            ready
                .await
                .map_err(|_| io::Error::other("system DNS waiter stopped"))?;
        }
        waiting.lookup = None;
        result
            .await
            .map_err(|_| io::Error::other("system DNS worker stopped"))?
    }

    // Skip waiters still blocked on a client or name. A wake permits a
    // fresh admission attempt and never reserves a worker for a paused task.
    fn wake_one(&self, mut state: MutexGuard<'_, State>) {
        if state.active.len() == self.limit {
            return;
        }
        let Some(index) = state.waiting.iter().position(|w| {
            w.lookup.eligible(&state.active, self.per_client) && !w.lookup.cancelled()
        }) else {
            return;
        };
        let waiter = state.waiting.remove(index);
        drop(state);
        if let Some(waiter) = waiter {
            let _ = waiter.wake.send(());
        }
    }

    fn submit(self: &Arc<Self>, job: Job) -> io::Result<Option<(Job, oneshot::Receiver<()>)>> {
        let mut state = self.state.lock();
        if job.lookup.cancelled() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if state.active.len() == self.limit || !job.lookup.eligible(&state.active, self.per_client)
        {
            let (wake, ready) = oneshot::channel();
            state.waiting.push_back(Waiter {
                lookup: job.lookup.clone(),
                wake,
            });
            return Ok(Some((job, ready)));
        }
        if state.workers == state.active.len() {
            let pool = self.clone();
            thread::Builder::new()
                .name("aioduct-dns".into())
                .spawn(move || pool.worker())?;
            state.workers += 1;
        }
        state.active.push(job.lookup.clone());
        state.pending.push_back(job);
        self.work.notify_one();
        Ok(None)
    }

    fn next_job(&self) -> Option<Job> {
        let mut state = self.state.lock();
        loop {
            if let Some(job) = state.pending.pop_front() {
                return Some(job);
            }
            if self.work.wait_for(&mut state, self.idle).timed_out() && state.pending.is_empty() {
                state.workers -= 1;
                return None;
            }
        }
    }

    fn worker(&self) {
        while let Some(Job {
            lookup,
            operation,
            reply,
        }) = self.next_job()
        {
            // Unwinding must return the slot and leave the worker usable.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let permit = Permit {
                    pool: self,
                    lookup: &lookup,
                };
                if reply.is_canceled() || lookup.cancelled() {
                    return;
                }
                let result = operation(&lookup.host, lookup.port);
                drop(permit);
                if !lookup.cancelled() {
                    let _ = reply.send(result);
                }
            }));
        }
    }
}

#[cfg(test)]
mod tests;
