use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use crate::clock::AttachedClock;
use crate::error::AioductError;
use crate::runtime::time::LimiterSleep;

use super::BandwidthLimiter;

pin_project! {
    /// Body wrapper that enforces bandwidth limits on data frames.
    ///
    /// Generic over the inner body type `B` — works with both `BoxBodySend`
    /// (`SendMode`) and `BoxBodyLocal` (`LocalMode`).
    pub(crate) struct BandwidthBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        limiter: BandwidthLimiter<AttachedClock>,
        pending: Option<Bytes>,
        #[pin]
        sleep: Option<LimiterSleep<S>>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> BandwidthBody<B, S> {
    pub(crate) fn new(inner: B, limiter: BandwidthLimiter<AttachedClock>) -> Self {
        limiter.assert_limiter_runtime::<S>();
        Self {
            inner,
            limiter,
            pending: None,
            sleep: None,
        }
    }
}

impl<B, S> Body for BandwidthBody<B, S>
where
    B: Body<Data = Bytes, Error = AioductError>,
    S: crate::runtime::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        loop {
            if let Some(sleep) = this.sleep.as_mut().as_pin_mut() {
                std::task::ready!(sleep.poll(cx));
                this.sleep.set(None);
            }

            let mut data = match this.pending.take() {
                Some(data) => data,
                None => match this.inner.as_mut().poll_frame(cx) {
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) => data,
                        Err(trailers) => return Poll::Ready(Some(Ok(trailers))),
                    },
                    other => return other,
                },
            };

            // Another response can use the same bucket between polls. Only
            // release bytes granted by this atomic withdrawal, and compute any
            // remaining batch refill deadline under the same lock acquisition so
            // already-accrued sub-byte time is never overslept.
            let (granted, deadline) = this.limiter.try_consume_or_body_deadline(data.len() as u64);
            let granted = granted as usize;
            if granted == data.len() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            // A fast reader can earn a few more bytes on every poll. Also
            // schedule the next refill after a partial grant so it yields.
            let chunk = (granted != 0).then(|| data.split_to(granted));
            *this.pending = Some(data);
            if let Some(end) = deadline {
                this.sleep
                    .set(Some(this.limiter.sleep_for_limiter::<S>(end)));
            }
            if let Some(chunk) = chunk {
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream() && self.pending.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(data) = &self.pending {
            let buffered = data.len() as u64;
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(buffered));
            }
            hint.set_lower(hint.lower().saturating_add(buffered));
        }
        hint
    }
}

#[cfg(all(
    test,
    not(miri),
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod tests {
    use std::pin::pin;

    use http_body_util::{BodyExt, Full};

    use crate::runtime::RuntimeCompletion;

    use super::*;

    fn oversized_frame_finishes_in_order<R: RuntimeCompletion>() {
        R::block_on(async {
            let data = Bytes::from((0..120).collect::<Vec<u8>>());
            let inner = Full::new(data.clone()).map_err(|never| match never {});
            let limiter = BandwidthLimiter::for_runtime::<R>(100)
                .unwrap()
                .into_attached();
            let mut body = pin!(BandwidthBody::<_, R>::new(inner, limiter));
            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(first, data[..100]);
            assert_eq!(body.size_hint().exact(), Some(20));
            assert!(!body.is_end_stream());
            let rest = body.as_mut().collect().await.unwrap().to_bytes();
            assert_eq!(rest, data[100..]);
            assert_eq!(body.size_hint().exact(), Some(0));
            assert!(body.is_end_stream());
        })
        .unwrap();
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_oversized_frame_finishes_in_order() {
        oversized_frame_finishes_in_order::<crate::runtime::TokioRuntime>();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_paused_bandwidth_body_advances_without_spinning() {
        use std::time::Duration;

        use crate::runtime::TokioRuntime;

        let start = TokioRuntime::now();
        let data = Bytes::from(vec![7u8; 2500]);
        let inner = Full::new(data.clone()).map_err(|never| match never {});
        let limiter = BandwidthLimiter::for_runtime::<TokioRuntime>(1000)
            .unwrap()
            .into_attached();
        let mut body = pin!(BandwidthBody::<_, TokioRuntime>::new(inner, limiter));

        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), 1000);
        assert_eq!(TokioRuntime::now(), start);

        let rest = body.as_mut().collect().await.unwrap().to_bytes();
        assert_eq!(rest, data[1000..]);
        let elapsed = TokioRuntime::now().saturating_duration_since(start);
        assert!(
            elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(2),
            "expected ~1.5s of paused Tokio time, got {elapsed:?}"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_paused_bandwidth_body_stays_coherent_with_standalone_wait_and_consume() {
        use std::time::Duration;

        use crate::runtime::TokioRuntime;

        let limiter = BandwidthLimiter::for_runtime::<TokioRuntime>(1_000).unwrap();
        let start = TokioRuntime::now();
        let data = Bytes::from(vec![9u8; 2_000]);
        let inner = Full::new(data.clone()).map_err(|never| match never {});
        let mut body = pin!(BandwidthBody::<_, TokioRuntime>::new(
            inner,
            limiter.clone().into_attached(),
        ));

        // First frame drains the 1_000 B burst on this runtime-bound limiter.
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), 1_000);
        assert_eq!(TokioRuntime::now(), start);

        // Standalone inspection shares the exact same `OnceMonoClock`.
        tokio::time::advance(Duration::from_millis(400)).await;
        assert_eq!(limiter.wait_duration(1_000), Duration::from_millis(600));
        assert_eq!(limiter.try_consume(100), 100);
        assert_eq!(limiter.wait_duration(1_000), Duration::from_millis(700));

        let rest = body.as_mut().collect().await.unwrap().to_bytes();
        assert_eq!(rest, data[1_000..]);
        // 1_000 B body + 100 B standalone consume = 1_100 B total after burst.
        let elapsed = TokioRuntime::now().saturating_duration_since(start);
        assert!(
            elapsed >= Duration::from_millis(1_100) && elapsed < Duration::from_millis(1_200),
            "expected ~1.1s total elapsed time without oversleep, got {elapsed:?}"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn system_bandwidth_body_under_paused_tokio_does_not_refill_on_virtual_advance() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};
        use std::time::Duration;

        use crate::runtime::TokioRuntime;

        struct CountingWaker(AtomicUsize);
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let limiter = BandwidthLimiter::new(1).unwrap();
        assert_eq!(limiter.try_consume(1), 1);

        let inner = Full::new(Bytes::from_static(b"a")).map_err(|never| match never {});
        let mut body = pin!(BandwidthBody::<_, TokioRuntime>::new(
            inner,
            limiter.clone().into_attached(),
        ));
        let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "SystemClock BandwidthBody must not self-wake/spin when pending"
        );

        // Advancing paused Tokio time must not grant OS-clock bandwidth credit
        // or wake the OS-monotonic timer.
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "Tokio virtual advance must not wake a SystemClock BandwidthBody"
        );
        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));
        assert_eq!(limiter.try_consume(1), 0);

        // A short real-time SystemClock BandwidthBody completes on OS time
        // while Tokio's virtual clock remains paused.
        let tokio_before = TokioRuntime::now();
        let fast = BandwidthLimiter::new(100).unwrap();
        assert_eq!(fast.try_consume(100), 100);
        let fast_inner = Full::new(Bytes::from_static(b"xy")).map_err(|never| match never {});
        let mut fast_body = pin!(BandwidthBody::<_, TokioRuntime>::new(
            fast_inner,
            fast.into_attached(),
        ));
        let collected = fast_body.as_mut().collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), b"xy");
        assert_eq!(
            TokioRuntime::now(),
            tokio_before,
            "SystemClock BandwidthBody completion must not advance paused Tokio time"
        );
    }

    #[cfg(all(feature = "tokio", feature = "smol", feature = "compio"))]
    #[test]
    fn system_bandwidth_limiter_shares_budget_across_production_runtimes() {
        use crate::runtime::{CompioRuntime, SmolRuntime, TokioRuntime};

        let shared = BandwidthLimiter::new(200).unwrap();
        let consume_on = |bytes: usize| {
            let data = Bytes::from(vec![5u8; bytes]);
            Full::new(data).map_err(|never| match never {})
        };

        // Drain 100 B on Tokio, 100 B on smol, and 40 B on compio (240 B total
        // against a 200 B/s bucket with 200 B initial burst -> must span at
        // least 200 ms across the shared OS monotonic clock).
        let start = std::time::Instant::now();
        TokioRuntime::block_on(async {
            let mut body = pin!(BandwidthBody::<_, TokioRuntime>::new(
                consume_on(100),
                shared.clone().into_attached(),
            ));
            let out = body.as_mut().collect().await.unwrap().to_bytes();
            assert_eq!(out.len(), 100);
        })
        .unwrap();

        SmolRuntime::block_on(async {
            let mut body = pin!(BandwidthBody::<_, SmolRuntime>::new(
                consume_on(100),
                shared.clone().into_attached(),
            ));
            let out = body.as_mut().collect().await.unwrap().to_bytes();
            assert_eq!(out.len(), 100);
        })
        .unwrap();

        CompioRuntime::block_on(async {
            let mut body = pin!(BandwidthBody::<_, CompioRuntime>::new(
                consume_on(40),
                shared.clone().into_attached(),
            ));
            let out = body.as_mut().collect().await.unwrap().to_bytes();
            assert_eq!(out.len(), 40);
        })
        .unwrap();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(200),
            "240 B across Tokio/smol/compio on a 200 B/s shared limiter must span >= 200ms, got {:?}",
            start.elapsed()
        );
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_oversized_frame_finishes_in_order() {
        oversized_frame_finishes_in_order::<crate::runtime::SmolRuntime>();
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_oversized_frame_finishes_in_order() {
        oversized_frame_finishes_in_order::<crate::runtime::CompioRuntime>();
    }
}

#[cfg(test)]
mod unit_tests {
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use http::HeaderMap;
    use http_body_util::BodyExt;

    use crate::body::BoxBodySend;
    use crate::mode::LocalMode;
    use crate::response::ResponseBody;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    use super::*;

    struct OneChunkBody {
        data: Option<Bytes>,
    }

    impl Body for OneChunkBody {
        type Data = Bytes;
        type Error = AioductError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if let Some(data) = self.data.take() {
                Poll::Ready(Some(Ok(Frame::data(data))))
            } else {
                Poll::Ready(None)
            }
        }

        fn is_end_stream(&self) -> bool {
            self.data.is_none()
        }

        fn size_hint(&self) -> http_body::SizeHint {
            http_body::SizeHint::with_exact(self.data.as_ref().map(|d| d.len() as u64).unwrap_or(0))
        }
    }

    fn boxed_body(chunk: Bytes) -> BoxBodySend {
        crate::body::box_send_body(OneChunkBody { data: Some(chunk) })
    }

    fn local_body(chunk: Bytes) -> ResponseBody<LocalMode> {
        ResponseBody::<LocalMode>::from_boxed(Box::pin(OneChunkBody { data: Some(chunk) }))
    }

    #[test]
    fn partial_grants_wait_for_a_batch_and_recheck_shared_credit() {
        FakeRuntime::enter(|rt| {
            let limiter = BandwidthLimiter::for_runtime::<FakeRuntime>(4096).unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("x-end", "done".parse().unwrap());
            let inner =
                boxed_body(Bytes::from(vec![42; 8193])).with_trailers(async { Some(Ok(trailers)) });
            let mut body = pin!(BandwidthBody::<_, FakeRuntime>::new(
                inner,
                limiter.clone().into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            let first = match body.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
                other => panic!("expected first partial chunk, got: {other:?}"),
            };
            assert_eq!(first.len(), 4096);
            assert_eq!(body.size_hint().exact(), Some(4097));

            // Bytes accrued before the ~10.01 ms batch sleep expires must not
            // trigger a tiny frame.
            rt.advance(Duration::from_micros(500));
            assert!(body.as_mut().poll_frame(&mut cx).is_pending());

            // Advance past the batch sleep, then let a competing reader drain
            // all accrued credit. Timer expiry itself must grant no credit.
            rt.advance(Duration::from_millis(10));
            assert_eq!(limiter.try_consume(4096), 43);
            assert!(body.as_mut().poll_frame(&mut cx).is_pending());

            // After one more batch interval (~10.01 ms, far shorter than a full
            // 1 s bucket), the body delivers the newly accrued batch.
            rt.advance(Duration::from_millis(11));
            let batch = match body.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
                other => panic!("expected next batch after sleep, got: {other:?}"),
            };
            assert_eq!(batch.len(), 45);
            assert_eq!(body.size_hint().exact(), Some(4052));

            // A full second refills the bucket to capacity and finishes the data.
            rt.advance(Duration::from_secs(1));
            let remainder = match body.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
                other => panic!("expected remaining bytes, got: {other:?}"),
            };
            assert_eq!(remainder.len(), 4052);
            assert_eq!(body.size_hint().exact(), Some(0));

            let end = match body.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => frame,
                other => panic!("expected trailers frame, got: {other:?}"),
            };
            assert_eq!(end.into_trailers().unwrap()["x-end"], "done");
            assert!(matches!(
                body.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn send_body_passes_through_with_sufficient_tokens() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            match result {
                Poll::Ready(Some(Ok(frame))) => {
                    assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
                }
                other => panic!("expected Ready(Ok(data)), got: {other:?}"),
            }
            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Ready(None)));
        });
    }

    #[test]
    fn local_body_passes_through_with_sufficient_tokens() {
        FakeLocalRuntime::enter(|_| {
            let body = local_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeLocalRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeLocalRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            match result {
                Poll::Ready(Some(Ok(frame))) => {
                    assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
                }
                other => panic!("expected Ready(Ok(data)), got: {other:?}"),
            }
            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Ready(None)));
        });
    }

    #[test]
    fn body_buffers_when_tokens_insufficient() {
        FakeRuntime::enter(|rt| {
            let body = boxed_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let mut wrapped = Box::pin(BandwidthBody::<_, FakeRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(result, Poll::Pending),
                "expected Pending, got: {result:?}"
            );
            assert!(!wrapped.is_end_stream());
            assert_eq!(rt.pending_timers(), 1);
            drop(wrapped);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn body_passes_zero_length_frame() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::new());
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Ready(Some(Ok(_)))));
        });
    }

    #[test]
    fn size_hint_delegates_to_inner() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(100)
                .unwrap()
                .into_attached();
            let wrapped = BandwidthBody::<_, FakeRuntime>::new(body, bw);
            assert_eq!(wrapped.size_hint().exact(), Some(5));
        });
    }

    #[test]
    fn smoke_end_to_end_throttle() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::from("ab"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(10_000)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(result, Poll::Ready(Some(Ok(_)))),
                "got: {result:?}"
            );
        });
    }

    #[test]
    fn non_data_frame_passes_through() {
        struct TrailerBody {
            sent_data: bool,
        }

        impl Body for TrailerBody {
            type Data = Bytes;
            type Error = AioductError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if !self.sent_data {
                    self.sent_data = true;
                    let mut trailers = HeaderMap::new();
                    trailers.insert("x-checksum", "abc123".parse().unwrap());
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                } else {
                    Poll::Ready(None)
                }
            }
        }

        FakeRuntime::enter(|_| {
            let body: BoxBodySend = crate::body::box_send_body(TrailerBody { sent_data: false });
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            match result {
                Poll::Ready(Some(Ok(frame))) => {
                    assert!(frame.is_trailers(), "expected trailers frame");
                }
                other => panic!("expected Ready(Ok(trailers)), got: {other:?}"),
            }
        });
    }

    #[test]
    fn is_end_stream_false_when_pending_data() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Pending));
            assert!(!wrapped.is_end_stream());
        });
    }

    #[test]
    fn error_from_inner_propagates() {
        struct ErrorBody;

        impl Body for ErrorBody {
            type Data = Bytes;
            type Error = AioductError;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(Some(Err(AioductError::BodyStream {
                    message: "test error".into(),
                })))
            }
        }

        FakeRuntime::enter(|_| {
            let body: BoxBodySend = crate::body::box_send_body(ErrorBody);
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Ready(Some(Err(_)))));
        });
    }

    #[test]
    fn inner_pending_propagates() {
        struct PendingBody;

        impl Body for PendingBody {
            type Data = Bytes;
            type Error = AioductError;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }

            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|_| {
            let body: BoxBodySend = crate::body::box_send_body(PendingBody);
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(matches!(result, Poll::Pending));
        });
    }

    #[test]
    fn is_end_stream_true_when_inner_done_no_pending() {
        FakeRuntime::enter(|_| {
            let body = boxed_body(Bytes::from("x"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1024)
                .unwrap()
                .into_attached();
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(body, bw));
            let mut cx = Context::from_waker(Waker::noop());

            let _ = wrapped.as_mut().poll_frame(&mut cx);
            assert!(wrapped.is_end_stream());
        });
    }

    #[test]
    fn pending_data_eventually_released_after_sleep() {
        FakeRuntime::enter(|rt| {
            let body = boxed_body(Bytes::from("hello"));
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1000).unwrap();
            assert_eq!(bw.try_consume(1000), 1000);
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            // Bucket is empty; `try_consume_or_body_deadline(5)` schedules a 5 ms sleep.
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Pending
            ));
            assert!(!wrapped.is_end_stream());

            // At 4 ms the sleep has not elapsed yet even though 4 bytes have accrued.
            rt.advance(Duration::from_millis(4));
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Pending
            ));

            // At 5 ms the sleep elapses and refill() has replenished all 5 bytes.
            rt.advance(Duration::from_millis(1));
            match wrapped.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
                }
                other => panic!("expected Ready(Ok(data)), got: {other:?}"),
            }
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert!(wrapped.is_end_stream());
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn local_body_buffers_when_tokens_insufficient() {
        FakeLocalRuntime::enter(|rt| {
            let body = local_body(Bytes::from("throttled"));
            let bw = BandwidthLimiter::for_runtime::<FakeLocalRuntime>(1).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let mut wrapped = Box::pin(BandwidthBody::<_, FakeLocalRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            let result = wrapped.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(result, Poll::Pending),
                "expected Pending for local body, got: {result:?}"
            );
            assert!(!wrapped.is_end_stream());
            assert_eq!(rt.pending_timers(), 1);
            drop(wrapped);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn local_body_pending_data_released_after_sleep() {
        FakeLocalRuntime::enter(|rt| {
            let body = local_body(Bytes::from("delayed"));
            let bw = BandwidthLimiter::for_runtime::<FakeLocalRuntime>(1000).unwrap();
            assert_eq!(bw.try_consume(1000), 1000);
            let mut wrapped = Box::pin(BandwidthBody::<_, FakeLocalRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            // Bucket is empty; `try_consume_or_body_deadline(7)` schedules a 7 ms sleep.
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Pending
            ));
            assert!(!wrapped.is_end_stream());

            // At 6 ms the sleep has not elapsed yet even though 6 bytes have accrued.
            rt.advance(Duration::from_millis(6));
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Pending
            ));

            // At 7 ms the sleep elapses and refill() has replenished all 7 bytes.
            rt.advance(Duration::from_millis(1));
            match wrapped.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    assert_eq!(frame.into_data().unwrap(), Bytes::from("delayed"));
                }
                other => panic!("expected Ready(Ok(data)) for local body, got: {other:?}"),
            }
            assert!(matches!(
                wrapped.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert!(wrapped.is_end_stream());
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn body_sleep_subtracts_accrued_fractional_time_without_oversleeping() {
        FakeRuntime::enter(|rt| {
            // At 1 B/s, drain the bucket at t=0, then let 600 ms accrue before
            // polling a 1-byte body: the body must sleep only 400 ms (until
            // t=1000 ms), not a full 1000 ms (until t=1600 ms).
            let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let body = boxed_body(Bytes::from("a"));
            let mut wrapped = pin!(BandwidthBody::<_, FakeRuntime>::new(
                body,
                bw.into_attached(),
            ));
            let mut cx = Context::from_waker(Waker::noop());

            rt.advance(Duration::from_millis(600));
            assert!(wrapped.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(399));
            assert!(wrapped.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(1));
            match wrapped.as_mut().poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    assert_eq!(frame.into_data().unwrap(), Bytes::from("a"));
                }
                other => panic!("expected Ready(Ok(\"a\")) at t=1000ms, got: {other:?}"),
            }
            assert_eq!(rt.pending_timers(), 0);
        });
    }
}
