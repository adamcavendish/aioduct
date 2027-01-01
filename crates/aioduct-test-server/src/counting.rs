use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct ConnectionCounterInner {
    connections: AtomicUsize,
    requests: AtomicUsize,
}

#[derive(Clone, Default)]
pub struct ConnectionCounter {
    inner: Arc<ConnectionCounterInner>,
}

impl ConnectionCounter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn connections(&self) -> usize {
        self.inner.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> usize {
        self.inner.requests.load(Ordering::SeqCst)
    }

    pub fn inc_connections(&self) -> usize {
        self.inner.connections.fetch_add(1, Ordering::SeqCst)
    }

    pub fn inc_requests(&self) -> usize {
        self.inner.requests.fetch_add(1, Ordering::SeqCst)
    }

    pub fn reset(&self) {
        self.inner.connections.store(0, Ordering::SeqCst);
        self.inner.requests.store(0, Ordering::SeqCst);
    }
}
