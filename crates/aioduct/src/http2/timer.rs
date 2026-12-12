use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::rt::{Sleep, Timer};

// Hyper requires Send + Sync sleeps even on a local executor. RuntimeCompletion
// permits local futures, so use the same executor-independent timer as DNS.
pub(super) struct KeepAliveTimer;

impl Timer for KeepAliveTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        Box::pin(KeepAliveSleep(async_io::Timer::after(duration)))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        Box::pin(KeepAliveSleep(async_io::Timer::at(deadline)))
    }
}

struct KeepAliveSleep(async_io::Timer);

impl Sleep for KeepAliveSleep {}

impl Future for KeepAliveSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.0).poll(cx).map(|_| ())
    }
}
