use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use crate::error::AioductError;

use super::BandwidthLimiter;

pin_project! {
    /// Body wrapper that enforces bandwidth limits on data frames.
    ///
    /// Generic over the inner body type `B` — works with both `BoxBodySend`
    /// (`SendMode`) and `BoxBodyLocal` (`LocalMode`).
    pub(crate) struct BandwidthBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        limiter: BandwidthLimiter,
        pending: Option<Bytes>,
        #[pin]
        sleep: Option<S::Sleep>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> BandwidthBody<B, S> {
    pub(crate) fn new(inner: B, limiter: BandwidthLimiter) -> Self {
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
            // release bytes granted by this atomic withdrawal.
            let granted = this.limiter.try_consume(data.len() as u64) as usize;
            if granted == data.len() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            // A fast reader can earn a few more bytes on every poll. Also
            // schedule the next refill after a partial grant so it yields.
            let chunk = (granted != 0).then(|| data.split_to(granted));
            let wait = this.limiter.body_refill_delay(data.len() as u64);
            *this.pending = Some(data);
            this.sleep.set(Some(S::sleep(wait)));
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

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
mod tests {
    use std::pin::pin;

    use http_body_util::{BodyExt, Full};

    use crate::runtime::RuntimeCompletion;

    use super::*;

    fn oversized_frame_finishes_in_order<R: RuntimeCompletion>() {
        R::block_on(async {
            let data = Bytes::from((0..120).collect::<Vec<u8>>());
            let inner = Full::new(data.clone()).map_err(|never| match never {});
            let mut body = pin!(BandwidthBody::<_, R>::new(
                inner,
                BandwidthLimiter::new(100),
            ));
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

#[cfg(all(test, feature = "tokio"))]
mod tokio_tests {
    use std::pin::pin;
    use std::sync::atomic::Ordering;
    use std::task::Waker;
    use std::time::Duration;

    use http::HeaderMap;
    use http_body_util::BodyExt;
    use tokio::time;

    use crate::body::BoxBodySend;
    use crate::runtime::tokio_rt::TokioRuntime;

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

    fn local_body(chunk: Bytes) -> crate::response::ResponseBody<crate::mode::LocalMode> {
        crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
            OneChunkBody { data: Some(chunk) },
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn partial_grants_wait_for_a_batch_and_recheck_shared_credit() {
        // Tokio's paused clock drives sleeps. Supply tokens explicitly so
        // the test is independent of the resolution of the limiter clock.
        let limiter = BandwidthLimiter::new(4096);
        limiter
            .inner
            .last_refill_ns
            .store(u64::MAX, Ordering::Relaxed);
        let mut trailers = HeaderMap::new();
        trailers.insert("x-end", "done".parse().unwrap());
        let inner =
            boxed_body(Bytes::from(vec![42; 8193])).with_trailers(async { Some(Ok(trailers)) });
        let mut body = pin!(BandwidthBody::<_, TokioRuntime>::new(
            inner,
            limiter.clone()
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), 4096);
        assert_eq!(body.size_hint().exact(), Some(4097));

        // A byte accrued between successive polls must not trigger a tiny frame.
        limiter.inner.tokens.store(1, Ordering::Relaxed);
        assert!(body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(limiter.try_consume(1), 1);
        time::advance(Duration::from_millis(50)).await;
        // A competing reader got that byte. The timer grants no credit.
        assert!(body.as_mut().poll_frame(&mut cx).is_pending());
        limiter.inner.tokens.store(4096, Ordering::Relaxed);
        let next = time::timeout(Duration::from_millis(50), body.frame())
            .await
            .expect("the next batch must not wait for an entire bucket");
        assert_eq!(next.unwrap().unwrap().into_data().unwrap().len(), 4096);
        assert_eq!(body.size_hint().exact(), Some(1));
        limiter.inner.tokens.store(1, Ordering::Relaxed);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            &[42][..]
        );
        let end = body.frame().await.unwrap().unwrap();
        assert_eq!(end.into_trailers().unwrap()["x-end"], "done");
        assert!(body.frame().await.is_none());
    }

    #[test]
    fn send_body_passes_through_with_sufficient_tokens() {
        let body = boxed_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
            }
            other => panic!("expected Ready(Ok(data)), got: {other:?}"),
        }
        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Ready(None)));
    }

    #[test]
    fn local_body_passes_through_with_sufficient_tokens() {
        let body = local_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
            }
            other => panic!("expected Ready(Ok(data)), got: {other:?}"),
        }
        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Ready(None)));
    }

    #[tokio::test]
    async fn body_buffers_when_tokens_insufficient() {
        let body = boxed_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(1);
        assert_eq!(bw.try_consume(1), 1);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(result, Poll::Pending),
            "expected Pending, got: {result:?}"
        );
        assert!(!wrapped.is_end_stream());
    }

    #[test]
    fn body_passes_zero_length_frame() {
        let body = boxed_body(Bytes::new());
        let bw = BandwidthLimiter::new(1);
        assert_eq!(bw.try_consume(1), 1);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Ready(Some(Ok(_)))));
    }

    #[test]
    fn size_hint_delegates_to_inner() {
        let body = boxed_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(100);
        let wrapped = BandwidthBody::<_, TokioRuntime>::new(body, bw);
        assert_eq!(wrapped.size_hint().exact(), Some(5));
    }

    #[test]
    fn smoke_end_to_end_throttle() {
        let body = boxed_body(Bytes::from("ab"));
        let bw = BandwidthLimiter::new(10_000);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(result, Poll::Ready(Some(Ok(_)))),
            "got: {result:?}"
        );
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
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("x-checksum", "abc123".parse().unwrap());
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                } else {
                    Poll::Ready(None)
                }
            }
        }

        let body: BoxBodySend = crate::body::box_send_body(TrailerBody { sent_data: false });
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                assert!(frame.is_trailers(), "expected trailers frame");
            }
            other => panic!("expected Ready(Ok(trailers)), got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn is_end_stream_false_when_pending_data() {
        let body = boxed_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(1);
        assert_eq!(bw.try_consume(1), 1);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Pending));
        assert!(!wrapped.is_end_stream());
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
                Poll::Ready(Some(Err(AioductError::Other("test error".into()))))
            }
        }

        let body: BoxBodySend = crate::body::box_send_body(ErrorBody);
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Ready(Some(Err(_)))));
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

        let body: BoxBodySend = crate::body::box_send_body(PendingBody);
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Pending));
    }

    #[test]
    fn is_end_stream_true_when_inner_done_no_pending() {
        let body = boxed_body(Bytes::from("x"));
        let bw = BandwidthLimiter::new(1024);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let _ = wrapped.as_mut().poll_frame(&mut cx);
        assert!(wrapped.is_end_stream());
    }

    #[tokio::test]
    async fn pending_data_eventually_released_after_sleep() {
        let body = boxed_body(Bytes::from("hello"));
        let bw = BandwidthLimiter::new(1000);
        bw.try_consume(1000);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Pending));

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let result = wrapped.as_mut().poll_frame(&mut cx);
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().unwrap(), Bytes::from("hello"));
            }
            other => panic!("expected Ready(Ok(data)), got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn local_body_buffers_when_tokens_insufficient() {
        let body = local_body(Bytes::from("throttled"));
        let bw = BandwidthLimiter::new(1);
        assert_eq!(bw.try_consume(1), 1);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(result, Poll::Pending),
            "expected Pending for local body, got: {result:?}"
        );
        assert!(!wrapped.is_end_stream());
    }

    #[tokio::test]
    async fn local_body_pending_data_released_after_sleep() {
        let body = local_body(Bytes::from("delayed"));
        let bw = BandwidthLimiter::new(1000);
        bw.try_consume(1000);
        let mut wrapped = Box::pin(BandwidthBody::<_, TokioRuntime>::new(body, bw));

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let result = wrapped.as_mut().poll_frame(&mut cx);
        assert!(matches!(result, Poll::Pending));

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let result = wrapped.as_mut().poll_frame(&mut cx);
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().unwrap(), Bytes::from("delayed"));
            }
            other => panic!("expected Ready(Ok(data)) for local body, got: {other:?}"),
        }
    }
}
