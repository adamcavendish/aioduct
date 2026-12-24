//! Driver-boundary OS entropy adapters.
//!
//! Pure protocol state machines and formatters never call into this module;
//! they accept explicit entropy bytes or RNG callbacks. Driver boundaries call
//! [`fill_os_random`] for security-sensitive values (failing closed with
//! [`AioductError::Entropy`] on OS failure) and [`non_crypto_random_bytes`] /
//! `non_crypto_jitter_u64` for non-cryptographic framing delimiters and retry
//! backoff jitter.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use crate::core::entropy::SplitMix64;
use crate::error::AioductError;

/// Fill `dest` with cryptographic random bytes from the host OS (`getrandom`).
///
/// Fails closed with [`AioductError::Entropy`] if the OS entropy source fails.
/// In unit tests running inside `FakeRuntime::enter` / `FakeLocalRuntime::enter`,
/// delegates to the thread-local deterministic test hook so tests and Miri runs
/// remain reproducible without OS entropy calls.
pub(crate) fn fill_os_random(dest: &mut [u8]) -> Result<(), AioductError> {
    #[cfg(test)]
    if let Some(result) = test_hook::fill(dest) {
        return result;
    }

    getrandom::fill(dest).map_err(AioductError::from_getrandom)
}

/// Fill a fixed-size array using an explicit fallible entropy callback.
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn fill_array_with<const N: usize>(
    fill_random: fn(&mut [u8]) -> Result<(), AioductError>,
) -> Result<[u8; N], AioductError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Fill `dest` with random bytes for non-cryptographic uses (multipart framing
/// boundaries and refresh retry backoff jitter).
///
/// Uses OS entropy via [`fill_os_random`] on every healthy platform, and falls
/// back to a lock-free atomic-counter-seeded [`SplitMix64`] only if the OS
/// entropy source returns an error so infallible standalone APIs and background
/// retry schedules never panic or stall.
fn fill_non_crypto_random(dest: &mut [u8]) {
    if fill_os_random(dest).is_ok() {
        return;
    }
    fill_non_crypto_fallback(dest);
}

/// Generate a fixed-size array of bytes for non-cryptographic uses.
#[inline]
pub(crate) fn non_crypto_random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_non_crypto_random(&mut out);
    out
}

/// Generate a `u64` for non-cryptographic retry backoff jitter.
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn non_crypto_jitter_u64() -> u64 {
    u64::from_le_bytes(non_crypto_random_bytes::<8>())
}

fn fill_non_crypto_fallback(dest: &mut [u8]) {
    static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let addr_mix = std::ptr::from_ref(&FALLBACK_COUNTER).addr() as u64;
    let mut rng = SplitMix64::new(seq ^ addr_mix.rotate_left(17) ^ 0x517C_C1B7_2722_0A95);
    rng.fill_bytes(dest);
}

#[cfg(test)]
mod test_hook {
    use std::cell::RefCell;
    use std::sync::Arc;

    use crate::error::AioductError;

    pub(crate) type EntropyFiller =
        Arc<dyn Fn(&mut [u8]) -> Result<(), AioductError> + Send + Sync>;

    thread_local! {
        static OVERRIDE: RefCell<Option<EntropyFiller>> = const { RefCell::new(None) };
    }

    pub(crate) struct TestEntropyGuard {
        previous: Option<EntropyFiller>,
    }

    impl Drop for TestEntropyGuard {
        fn drop(&mut self) {
            let displaced = OVERRIDE
                .try_with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.previous.take()))
                .ok();
            drop(displaced);
        }
    }

    pub(super) fn install(filler: EntropyFiller) -> TestEntropyGuard {
        let previous = OVERRIDE.with(|slot| slot.borrow_mut().replace(filler));
        TestEntropyGuard { previous }
    }

    pub(super) fn fill(dest: &mut [u8]) -> Option<Result<(), AioductError>> {
        let filler = OVERRIDE
            .try_with(|slot| slot.borrow().clone())
            .ok()
            .flatten()?;
        Some(filler(dest))
    }
}

#[cfg(test)]
pub(crate) use test_hook::{EntropyFiller, TestEntropyGuard};

#[cfg(test)]
pub(crate) fn install_test_entropy(filler: EntropyFiller) -> TestEntropyGuard {
    test_hook::install(filler)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn test_hook_overrides_fill_os_random_and_restores_on_drop() {
        let outer = Arc::new(Mutex::new(SplitMix64::new(100)));
        let outer_clone = Arc::clone(&outer);
        let outer_guard = install_test_entropy(Arc::new(move |dest| {
            outer_clone.lock().unwrap().fill_bytes(dest);
            Ok(())
        }));

        let mut a = [0u8; 16];
        fill_os_random(&mut a).unwrap();
        assert_eq!(a, SplitMix64::new(100).next_array::<16>());

        {
            let _inner_guard = install_test_entropy(Arc::new(|_dest| {
                Err(AioductError::Entropy {
                    os_code: Some(38),
                    message: "injected entropy failure".to_owned(),
                })
            }));
            let mut b = [0u8; 8];
            let err = fill_os_random(&mut b).unwrap_err();
            assert_eq!(
                err,
                AioductError::Entropy {
                    os_code: Some(38),
                    message: "injected entropy failure".to_owned(),
                }
            );

            // Non-cryptographic fallback must succeed and vary across calls
            // even while the OS entropy source is failing.
            let x = non_crypto_random_bytes::<16>();
            let y = non_crypto_random_bytes::<16>();
            assert_ne!(x, y);
        }

        // Outer hook restored cleanly after inner guard dropped.
        let mut expected_outer = SplitMix64::new(100);
        let _ = expected_outer.next_array::<16>();
        let mut c = [0u8; 16];
        fill_os_random(&mut c).unwrap();
        assert_eq!(c, expected_outer.next_array::<16>());

        drop(outer_guard);
    }

    #[test]
    fn test_hook_allows_reentrant_callback_and_reentrant_drop_without_borrow_panic() {
        use std::sync::atomic::AtomicBool;

        struct ReentrantOnDrop(Arc<AtomicBool>);
        impl Drop for ReentrantOnDrop {
            fn drop(&mut self) {
                let mut buf = [0u8; 8];
                fill_os_random(&mut buf).unwrap();
                assert_eq!(buf, [0xAA; 8]);
                self.0.store(true, Ordering::Release);
            }
        }

        let _outer = install_test_entropy(Arc::new(|dest| {
            dest.fill(0xAA);
            Ok(())
        }));

        let drop_ran = Arc::new(AtomicBool::new(false));
        let token = ReentrantOnDrop(Arc::clone(&drop_ran));
        let inner = install_test_entropy(Arc::new(move |dest| {
            let _keep_token = &token;
            // Re-entrantly install a nested guard inside the active hook callback.
            let _nested = install_test_entropy(Arc::new(|nested_dest| {
                nested_dest.fill(0x55);
                Ok(())
            }));
            fill_os_random(dest)
        }));

        let mut out = [0u8; 4];
        fill_os_random(&mut out).unwrap();
        assert_eq!(out, [0x55; 4]);

        // Dropping `inner` drops `token` AFTER `OVERRIDE` is restored to `_outer`
        // and the RefCell borrow is released, so `token`'s Drop sees `[0xAA; 8]`.
        drop(inner);
        assert!(drop_ran.load(Ordering::Acquire));
    }

    #[cfg(not(miri))]
    #[test]
    fn os_entropy_produces_distinct_non_zero_buffers() {
        let a = non_crypto_random_bytes::<16>();
        let b = non_crypto_random_bytes::<16>();
        assert_ne!(a, [0u8; 16]);
        assert_ne!(b, [0u8; 16]);
        assert_ne!(a, b);
    }
}
