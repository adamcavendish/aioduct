//! Hyper drives the body independently of the future waiting for headers.
//! When flow control stops body polls, only that future can enforce the gap.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use pin_project_lite::pin_project;

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::runtime::RuntimeCompletion;

use super::TimeoutBodyMode;

#[derive(Clone, Copy)]
enum Progress {
    Uploading(MonoTime),
    // The source timer runs inside request body observation. Let it report
    // the failure before Hyper turns it into a body error or stream reset.
    Producing,
    TimedOut,
    Finished,
}

pub(crate) struct UploadProgress {
    clock: MonoClock,
    duration: Duration,
    state: Mutex<Progress>,
    changed: event_listener::Event,
}

impl UploadProgress {
    #[inline]
    pub(crate) fn prepare_for_mode<M: TimeoutBodyMode>(
        clock: MonoClock,
        request: http::Request<M::BoxBody>,
        version: http::Version,
        timeout: Option<Duration>,
    ) -> (http::Request<M::BoxBody>, Option<Arc<Self>>) {
        Self::prepare(clock, request, version, timeout, M::box_tracked_upload)
    }

    fn prepare<B: Body>(
        clock: MonoClock,
        mut request: http::Request<B>,
        version: http::Version,
        timeout: Option<Duration>,
        wrap: impl FnOnce(TrackedUpload<B>) -> B,
    ) -> (http::Request<B>, Option<Arc<Self>>) {
        let Some(duration) = timeout else {
            return (request, None);
        };
        if version == http::Version::HTTP_3 || request.body().is_end_stream() {
            return (request, None);
        }
        // An intact request returned before submission already owns the
        // wrapper. Exclude time spent acquiring its replacement connection.
        if let Some(progress) = request.extensions().get::<Arc<Self>>().cloned() {
            progress.clock.assert_same_timeline(clock);
            *progress.state.lock() = Progress::Uploading(progress.clock.now());
            return (request, Some(progress));
        }
        let progress = Arc::new(Self {
            clock,
            duration,
            state: Mutex::new(Progress::Uploading(clock.now())),
            changed: Default::default(),
        });
        request.extensions_mut().insert(progress.clone());
        let request = request.map(|inner| {
            wrap(TrackedUpload {
                inner,
                remaining: Bytes::new(),
                clock: progress.clone(),
            })
        });
        (request, Some(progress))
    }

    fn record(&self, next: Progress) {
        let mut state = self.state.lock();
        if matches!(*state, Progress::TimedOut | Progress::Finished) {
            return;
        }
        let notify = matches!(*state, Progress::Producing) && !matches!(next, Progress::Producing);
        *state = next;
        drop(state);
        if notify {
            self.changed.notify(1);
        }
    }

    async fn expired<R: RuntimeCompletion>(&self) {
        self.clock.assert_runtime::<R>();
        loop {
            let progress = *self.state.lock();
            match progress {
                Progress::Uploading(at) => {
                    let end = at.saturating_add(self.duration);
                    if self.clock.now() >= end {
                        return;
                    }
                    self.clock.sleep_until::<R>(end).await;
                }
                Progress::Producing => {
                    let changed = self.changed.listen();
                    if matches!(*self.state.lock(), Progress::Producing) {
                        changed.await;
                    }
                }
                Progress::TimedOut => return,
                Progress::Finished => std::future::pending().await,
            }
        }
    }

    pub(crate) async fn watch<R, T, E>(
        clock: Option<Arc<Self>>,
        send: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E>
    where
        R: RuntimeCompletion,
        E: From<AioductError>,
    {
        let Some(clock) = clock else {
            return send.await;
        };
        match super::race_deadline(send, clock.expired::<R>()).await {
            Some(Ok(response)) => Ok(response),
            Some(Err(error)) if !matches!(*clock.state.lock(), Progress::TimedOut) => Err(error),
            _ => Err(AioductError::WriteTimeout.into()),
        }
    }
}

pin_project! {
    pub(crate) struct TrackedUpload<B> {
        #[pin]
        inner: B,
        remaining: Bytes,
        clock: Arc<UploadProgress>,
    }

    impl<B> PinnedDrop for TrackedUpload<B> {
        fn drop(this: Pin<&mut Self>) {
            // With a known Content-Length Hyper may drop the source after
            // the last byte without polling for EOF.
            let mut state = this.clock.state.lock();
            if !matches!(*state, Progress::TimedOut) {
                *state = Progress::Finished;
            }
        }
    }
}

impl<B: Body<Data = Bytes, Error = AioductError>> Body for TrackedUpload<B> {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let mut this = self.project();
        if this.remaining.is_empty() {
            match this.inner.as_mut().poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => *this.remaining = data,
                    Err(trailers) => {
                        this.clock.record(Progress::Finished);
                        return Poll::Ready(Some(Ok(trailers)));
                    }
                },
                Poll::Pending => {
                    this.clock.record(Progress::Producing);
                    return Poll::Pending;
                }
                Poll::Ready(Some(Err(AioductError::WriteTimeout))) => {
                    this.clock.record(Progress::TimedOut);
                    return Poll::Ready(Some(Err(AioductError::WriteTimeout)));
                }
                other => {
                    this.clock.record(Progress::Finished);
                    return other;
                }
            }
        }

        // A single buffered frame can exceed the entire transport window.
        // Keep its tail until Hyper asks for more, without copying the bytes.
        let data = this.remaining.split_to(this.remaining.len().min(16 * 1024));
        if this.remaining.is_empty() && this.inner.is_end_stream() {
            this.clock.record(Progress::Finished);
        } else if !data.is_empty() {
            this.clock
                .record(Progress::Uploading(this.clock.clock.now()));
        }
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        let remaining = self.remaining.len() as u64;
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(remaining));
        }
        hint.set_lower(hint.lower().saturating_add(remaining));
        hint
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::Bytes;
    use http_body::{Body, Frame};

    use super::{TrackedUpload, UploadProgress};
    use crate::clock::MonoClock;
    use crate::error::AioductError;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::FakeRuntime;

    type FramePoll = Poll<Option<Result<Frame<Bytes>, AioductError>>>;

    struct QueueBody {
        frames: VecDeque<FramePoll>,
    }

    impl Body for QueueBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> FramePoll {
            self.frames.pop_front().unwrap_or(Poll::Pending)
        }
    }

    #[test]
    fn upload_progress_tracks_virtual_clock_resets_on_progress_and_times_out_on_stall() {
        FakeRuntime::enter(|rt| {
            let mono_clock = MonoClock::for_runtime::<FakeRuntime>();
            let start = FakeRuntime::now();
            let body = QueueBody {
                frames: VecDeque::from([
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk-1"))))),
                    Poll::Pending,
                ]),
            };
            let req = http::Request::new(body);
            let mut tracked_slot: Option<TrackedUpload<QueueBody>> = None;
            let (mut req, clock) = UploadProgress::prepare(
                mono_clock,
                req,
                http::Version::HTTP_11,
                Some(Duration::from_secs(5)),
                |tracked: TrackedUpload<QueueBody>| {
                    tracked_slot = Some(tracked);
                    QueueBody {
                        frames: VecDeque::new(),
                    }
                },
            );
            let clock = clock.expect("upload clock must be installed");
            {
                let mut tracked = pin!(tracked_slot.take().unwrap());

                // Advance 3s and emit a data frame; this must reset the stall clock
                // against `FakeRuntime::now()` (`t = 3s`), pushing expiry from `t = 5s`
                // out to `t = 8s`.
                rt.advance(Duration::from_secs(3));
                let frame_at = FakeRuntime::now();
                let mut noop_cx = Context::from_waker(Waker::noop());
                let first = tracked.as_mut().poll_frame(&mut noop_cx);
                assert!(matches!(first, Poll::Ready(Some(Ok(_)))));

                // Verify `watch` stays Pending past `start + 5s` (`t = 7s`), proving
                // the progress reset actually used `FakeRuntime::now()`, then fires
                // at the exact `frame_at + 5s` (`t = 8s`) virtual deadline.
                let mut watch = pin!(UploadProgress::watch::<FakeRuntime, (), AioductError>(
                    Some(Arc::clone(&clock)),
                    std::future::pending(),
                ));
                assert!(watch.as_mut().poll(&mut noop_cx).is_pending());
                rt.advance(Duration::from_secs(4)); // t = 7s (> start + 5s, < frame_at + 5s)
                assert!(watch.as_mut().poll(&mut noop_cx).is_pending());
                rt.advance(Duration::from_secs(1)); // t = 8s == frame_at + 5s
                assert!(matches!(
                    watch.as_mut().poll(&mut noop_cx),
                    Poll::Ready(Err(AioductError::WriteTimeout))
                ));
                assert_eq!(FakeRuntime::now(), frame_at.plus(Duration::from_secs(5)));
            }

            // Re-preparing a returned request resets its stall timestamp on the
            // same virtual clock without re-wrapping.
            rt.advance(Duration::from_secs(2)); // t = 10s
            let reset_at = FakeRuntime::now();
            let (reprepared, clock) = UploadProgress::prepare(
                mono_clock,
                std::mem::replace(
                    &mut req,
                    http::Request::new(QueueBody {
                        frames: VecDeque::new(),
                    }),
                ),
                http::Version::HTTP_11,
                Some(Duration::from_secs(5)),
                |_| unreachable!("returned request must not be wrapped twice"),
            );
            drop(reprepared);

            let result: Result<(), AioductError> =
                rt.block_on(UploadProgress::watch::<FakeRuntime, (), AioductError>(
                    clock,
                    std::future::pending(),
                ));
            assert!(matches!(result, Err(AioductError::WriteTimeout)));
            assert_eq!(FakeRuntime::now(), reset_at.plus(Duration::from_secs(5)));
            assert_eq!(
                FakeRuntime::now().saturating_duration_since(start),
                Duration::from_secs(15)
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn upload_progress_preserves_timed_out_across_subsequent_body_polls() {
        FakeRuntime::enter(|rt| {
            let body = QueueBody {
                frames: VecDeque::from([
                    Poll::Ready(Some(Err(AioductError::WriteTimeout))),
                    Poll::Ready(None),
                ]),
            };
            let req = http::Request::new(body);
            let mut tracked_slot: Option<TrackedUpload<QueueBody>> = None;
            let mono_clock = MonoClock::for_runtime::<FakeRuntime>();
            let (_req, clock) = UploadProgress::prepare(
                mono_clock,
                req,
                http::Version::HTTP_11,
                Some(Duration::from_secs(5)),
                |tracked: TrackedUpload<QueueBody>| {
                    tracked_slot = Some(tracked);
                    QueueBody {
                        frames: VecDeque::new(),
                    }
                },
            );
            let clock = clock.expect("upload clock must be installed");
            let mut tracked = pin!(tracked_slot.take().unwrap());
            let mut cx = Context::from_waker(Waker::noop());

            assert!(matches!(
                tracked.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(AioductError::WriteTimeout)))
            ));
            // A subsequent EOF poll must not overwrite `Progress::TimedOut` with `Finished`.
            assert!(matches!(
                tracked.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));

            let outcome: Result<(), AioductError> = rt.block_on(UploadProgress::watch::<
                FakeRuntime,
                (),
                AioductError,
            >(Some(clock), async {
                Err(AioductError::BodyStream {
                    message: "hyper wrapper".to_owned(),
                })
            }));
            assert!(matches!(outcome, Err(AioductError::WriteTimeout)));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn upload_progress_preserves_finished_across_post_trailer_polls() {
        FakeRuntime::enter(|rt| {
            let body = QueueBody {
                frames: VecDeque::from([
                    Poll::Ready(Some(Ok(Frame::trailers(http::HeaderMap::new())))),
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                        b"stray-after-trailers",
                    ))))),
                    Poll::Pending,
                    Poll::Ready(Some(Err(AioductError::WriteTimeout))),
                ]),
            };
            let req = http::Request::new(body);
            let mut tracked_slot: Option<TrackedUpload<QueueBody>> = None;
            let mono_clock = MonoClock::for_runtime::<FakeRuntime>();
            let (_req, clock) = UploadProgress::prepare(
                mono_clock,
                req,
                http::Version::HTTP_11,
                Some(Duration::ZERO),
                |tracked: TrackedUpload<QueueBody>| {
                    tracked_slot = Some(tracked);
                    QueueBody {
                        frames: VecDeque::new(),
                    }
                },
            );
            let clock = clock.expect("upload clock must be installed");
            let mut tracked = pin!(tracked_slot.take().unwrap());
            let mut cx = Context::from_waker(Waker::noop());

            // Poll 1: trailers transition `UploadProgress` to `Progress::Finished`.
            assert!(matches!(
                tracked.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers()
            ));

            // Poll 2: a stray data frame after trailers must not re-arm `WriteTimeout`.
            assert!(matches!(
                tracked.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Ok(frame))) if frame.is_data()
            ));
            {
                let mut watch = pin!(UploadProgress::watch::<FakeRuntime, (), AioductError>(
                    Some(Arc::clone(&clock)),
                    std::future::pending(),
                ));
                assert!(watch.as_mut().poll(&mut cx).is_pending());
            }

            // Polls 3 & 4: `Pending` and `WriteTimeout` after `Finished` must also be ignored.
            assert!(tracked.as_mut().poll_frame(&mut cx).is_pending());
            assert!(matches!(
                tracked.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(AioductError::WriteTimeout)))
            ));

            let outcome: Result<(), AioductError> = rt.block_on(UploadProgress::watch::<
                FakeRuntime,
                (),
                AioductError,
            >(Some(clock), async {
                Err(AioductError::BodyStream {
                    message: "send error after finish".to_owned(),
                })
            }));
            assert!(matches!(
                outcome,
                Err(AioductError::BodyStream { message })
                    if message == "send error after finish"
            ));
            assert_eq!(rt.pending_timers(), 0);
        });
    }
}
