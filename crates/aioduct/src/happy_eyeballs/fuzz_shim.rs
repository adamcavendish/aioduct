//! Thin internal re-export facade for `fuzz_happy_eyeballs`.
//!
//! Keeps `clock::MonoClock` and `futures_channel::oneshot` encapsulated behind
//! opaque wrappers so `fuzz/Cargo.toml` needs no extra dependencies.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;

use crate::clock::fuzz_shim::FuzzMonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::runtime::RuntimeCompletion;

pub use super::driver::{Admission, Attempt, AttemptStart, PendingTcp, race, race_while};
pub use super::machine::{
    AdmissionOutcome, AttemptOutcome, HAPPY_EYEBALLS_DELAY, HappyEyeballsAction,
    HappyEyeballsEvent, HappyEyeballsMachine, MIN_ATTEMPT_DELAY, RaceOutcome, interleave,
    is_canonical_ipv6,
};

/// Opaque wrapper around the `oneshot::Receiver<MonoTime>` produced by
/// `AttemptStart::channel_for` and `AttemptStart::fallback_clock`.
pub struct FuzzFallbackReceiver(futures_channel::oneshot::Receiver<MonoTime>);

impl FuzzFallbackReceiver {
    /// Attempt to receive the recorded monotonic timestamp without blocking.
    pub fn try_recv(&mut self) -> Option<MonoTime> {
        self.0.try_recv().ok().flatten()
    }
}

/// Forward `AttemptStart::channel_for` without exposing `MonoClock` or `oneshot`.
pub fn attempt_start_channel_for(clock: FuzzMonoClock) -> (AttemptStart, FuzzFallbackReceiver) {
    let (start, rx) = AttemptStart::channel_for(clock.into_inner());
    (start, FuzzFallbackReceiver(rx))
}

/// Forward `AttemptStart::fallback_clock` without exposing `oneshot`.
pub fn attempt_start_fallback_clock(start: &mut AttemptStart) -> Option<FuzzFallbackReceiver> {
    start.fallback_clock().map(FuzzFallbackReceiver)
}

/// Forward `happy_eyeballs::driver::race_candidates` without exposing `MonoClock`.
pub fn race_candidates<'a, R, M, A, T, Reserve, Dial>(
    clock: FuzzMonoClock,
    addrs: &'a [M],
    failure: &'a mut Option<AioductError>,
    allow_parallel: impl Future<Output = ()> + 'a,
    reserve: impl Fn(M) -> Reserve + 'a,
    dial: impl FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Dial> + 'a,
) -> impl Future<Output = Result<Option<(T, M, usize)>, AioductError>> + 'a
where
    R: RuntimeCompletion,
    M: Copy + Into<SocketAddr> + Unpin + 'a,
    A: 'a,
    T: 'a,
    Reserve: Future<Output = io::Result<Admission<A>>> + 'a,
    Dial: Future<Output = Attempt<T>> + 'a,
{
    super::driver::race_candidates::<R, M, A, T, Reserve, Dial>(
        clock.into_inner(),
        addrs,
        failure,
        allow_parallel,
        reserve,
        dial,
    )
}
