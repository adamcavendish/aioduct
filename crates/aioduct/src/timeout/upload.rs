//! Hyper drives the body independently of the future waiting for headers.
//! When flow control stops body polls, only that future can enforce the gap.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use pin_project_lite::pin_project;

use crate::error::AioductError;
use crate::runtime::RuntimeCompletion;

#[derive(Clone, Copy)]
enum Progress {
    Uploading(Instant),
    // The source timer runs inside request body observation. Let it report
    // the failure before Hyper turns it into a body error or stream reset.
    Producing,
    TimedOut,
    Finished,
}

pub(crate) struct UploadProgress {
    duration: Duration,
    state: Mutex<Progress>,
    changed: event_listener::Event,
}

impl UploadProgress {
    pub(crate) fn prepare<B: Body>(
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
        if let Some(clock) = request.extensions().get::<Arc<Self>>().cloned() {
            *clock.state.lock() = Progress::Uploading(Instant::now());
            return (request, Some(clock));
        }
        let clock = Arc::new(Self {
            duration,
            state: Mutex::new(Progress::Uploading(Instant::now())),
            changed: Default::default(),
        });
        request.extensions_mut().insert(clock.clone());
        let request = request.map(|inner| {
            wrap(TrackedUpload {
                inner,
                remaining: Bytes::new(),
                clock: clock.clone(),
            })
        });
        (request, Some(clock))
    }

    fn record(&self, next: Progress) {
        let mut state = self.state.lock();
        let notify = matches!(*state, Progress::Producing) && !matches!(next, Progress::Producing);
        *state = next;
        drop(state);
        if notify {
            self.changed.notify(1);
        }
    }

    async fn expired<R: RuntimeCompletion>(&self) {
        loop {
            let progress = *self.state.lock();
            match progress {
                Progress::Uploading(at) => {
                    let remaining = self.duration.saturating_sub(at.elapsed());
                    if remaining.is_zero() {
                        return;
                    }
                    R::sleep(remaining).await;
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
            this.clock.record(Progress::Uploading(Instant::now()));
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
