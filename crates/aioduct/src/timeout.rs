use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::Body;
use http_body::Frame;
use pin_project_lite::pin_project;

mod upload;
pub(crate) use upload::UploadProgress;

pin_project! {
    #[project = TimeoutProj]
    pub enum Timeout<F, S> {
        NoTimeout { #[pin] future: F },
        WithTimeout { #[pin] future: F, #[pin] sleep: S },
    }
}

impl<F, S, T, E> Future for Timeout<F, S>
where
    F: Future<Output = Result<T, E>>,
    S: Future<Output = ()>,
    E: From<crate::error::AioductError>,
{
    type Output = Result<T, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            TimeoutProj::NoTimeout { future } => future.poll(cx),
            TimeoutProj::WithTimeout { future, sleep } => {
                if let Poll::Ready(result) = future.poll(cx) {
                    return Poll::Ready(result);
                }
                if let Poll::Ready(()) = sleep.poll(cx) {
                    return Poll::Ready(Err(crate::error::AioductError::Timeout.into()));
                }
                Poll::Pending
            }
        }
    }
}

struct CompletionSignal {
    now: fn() -> Instant,
    completed_at: OnceLock<Instant>,
    changed: event_listener::Event,
}

impl CompletionSignal {
    fn deadline(&self, duration: Duration) -> Option<Instant> {
        self.completed_at.get()?.checked_add(duration)
    }

    /// The upload driver can finish while the caller is parked. Charge the
    /// elapsed time even if the caller first observes completion much later.
    async fn first_byte_deadline<R: crate::runtime::RuntimeCompletion>(
        self: Arc<Self>,
        duration: Duration,
    ) {
        let completed_at = loop {
            if let Some(at) = self.completed_at.get() {
                break *at;
            }
            let listener = self.changed.listen();
            if self.completed_at.get().is_none() {
                listener.await;
            }
        };
        if let Some(sleep) =
            crate::runtime::time::DeadlineSleep::<R>::for_elapsed(completed_at, duration)
        {
            sleep.await;
        }
    }

    fn finish(&self) {
        if self.completed_at.get().is_none() && self.completed_at.set((self.now)()).is_ok() {
            self.changed.notify(usize::MAX);
        }
    }
}

/// Tracks the upload whose final response headers the forwarder is waiting for.
/// Hyper can return that exact body before submission. A reconstructed request
/// starts a separate wait when its new body reaches the transport.
pub(crate) struct FirstByte {
    now: fn() -> Instant,
    duration: Duration,
    active: parking_lot::Mutex<Option<Arc<CompletionSignal>>>,
}

impl FirstByte {
    #[cfg(test)]
    pub(crate) fn new(duration: Duration) -> Self {
        Self {
            now: Instant::now,
            duration,
            active: Default::default(),
        }
    }

    pub(crate) fn for_runtime<R: crate::runtime::RuntimeCompletion>(duration: Duration) -> Self {
        Self {
            now: R::now,
            duration,
            active: Default::default(),
        }
    }

    pub(crate) fn prepare<B: Body>(
        &self,
        request: http::Request<B>,
        wrap: impl FnOnce(BodyCompletion<B>) -> B,
    ) -> http::Request<B> {
        if let Some(signal) = request.extensions().get::<Arc<CompletionSignal>>() {
            *self.active.lock() = Some(signal.clone());
            return request;
        }
        let (mut head, body) = request.into_parts();
        let (body, signal) = mark_body_completion(body, self.now);
        *self.active.lock() = Some(signal.clone());
        head.extensions.insert(signal);
        http::Request::from_parts(head, wrap(body))
    }

    pub(crate) fn clear(&self) {
        self.active.lock().take();
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.active.lock().as_ref()?.deadline(self.duration)
    }

    pub(crate) async fn expired<R: crate::runtime::RuntimeCompletion>(&self) {
        let mut active = None;
        std::future::poll_fn(|cx| {
            let selected = self.active.lock().clone();
            match selected {
                Some(signal) => {
                    if active
                        .as_ref()
                        .is_none_or(|(old, _)| !Arc::ptr_eq(old, &signal))
                    {
                        let deadline = signal.clone().first_byte_deadline::<R>(self.duration);
                        active = Some((signal, Box::pin(deadline)));
                    }
                }
                None => active = None,
            }
            if let Some((_, timer)) = active.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await
    }
}

pin_project! {
    /// Body wrapper that records when request upload has ended.
    pub(crate) struct BodyCompletion<B> {
        #[pin]
        inner: B,
        complete: Arc<CompletionSignal>,
    }
}

fn mark_body_completion<B>(
    body: B,
    now: fn() -> Instant,
) -> (BodyCompletion<B>, Arc<CompletionSignal>)
where
    B: Body,
{
    let complete = Arc::new(CompletionSignal {
        now,
        completed_at: OnceLock::new(),
        changed: Default::default(),
    });
    if body.is_end_stream() {
        complete.finish();
    }
    (
        BodyCompletion {
            inner: body,
            complete: complete.clone(),
        },
        complete,
    )
}

impl<B> Body for BodyCompletion<B>
where
    B: Body<Data = Bytes, Error = crate::error::AioductError>,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                this.complete.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.complete.finish();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if this.inner.is_end_stream() {
                    this.complete.finish();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Race a future against an optional connect timeout using the runtime's sleep.
///
/// Maps `AioductError::Timeout` to `AioductError::ConnectTimeout` so proxy handshake timeouts
/// are classified correctly by `is_connect()`.
pub(crate) async fn connect_timeout<R, F, T>(
    future: F,
    timeout: Option<Duration>,
) -> Result<T, crate::error::AioductError>
where
    R: crate::runtime::RuntimeCompletion,
    F: Future<Output = Result<T, crate::error::AioductError>>,
{
    match timeout {
        Some(duration) => {
            match (Timeout::WithTimeout {
                future,
                sleep: R::sleep(duration),
            })
            .await
            {
                Err(crate::error::AioductError::Timeout) => {
                    Err(crate::error::AioductError::ConnectTimeout)
                }
                other => other,
            }
        }
        None => future.await,
    }
}

pin_project! {
    /// Body wrapper that enforces a timeout between data chunks.
    ///
    /// Generic over the inner body type `B` — works with both `BoxBodySend`
    /// (Send path) and `ResponseBody<LocalMode>` (Local path).
    pub(crate) struct ReadTimeoutBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        duration: Duration,
        #[pin]
        sleep: Option<S::Sleep>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> ReadTimeoutBody<B, S> {
    pub fn new(inner: B, duration: Duration) -> Self {
        Self {
            inner,
            duration,
            sleep: None,
        }
    }
}

impl<B, S> http_body::Body for ReadTimeoutBody<B, S>
where
    B: http_body::Body<Data = Bytes, Error = crate::error::AioductError>,
    S: crate::runtime::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        match this.inner.poll_frame(cx) {
            Poll::Ready(result) => {
                this.sleep.set(None);
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.sleep.as_ref().get_ref().is_none() {
                    this.sleep.set(Some(S::sleep(*this.duration)));
                }
                if let Some(sleep) = this.sleep.as_mut().as_pin_mut()
                    && let Poll::Ready(()) = sleep.poll(cx)
                {
                    this.sleep.set(None);
                    return Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Limits time waiting for the request body source to produce a frame.
    /// Hyper backpressure is tracked separately by `UploadProgress`.
    pub(crate) struct WriteTimeoutBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        duration: Duration,
        #[pin]
        sleep: Option<S::Sleep>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> WriteTimeoutBody<B, S> {
    pub fn new(inner: B, duration: Duration) -> Self {
        Self {
            inner,
            duration,
            sleep: None,
        }
    }
}

impl<B, S> http_body::Body for WriteTimeoutBody<B, S>
where
    B: http_body::Body<Data = Bytes, Error = crate::error::AioductError>,
    S: crate::runtime::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        match this.inner.poll_frame(cx) {
            Poll::Ready(result) => {
                this.sleep.set(None);
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.sleep.as_ref().get_ref().is_none() {
                    this.sleep.set(Some(S::sleep(*this.duration)));
                }
                if let Some(sleep) = this.sleep.as_mut().as_pin_mut()
                    && let Poll::Ready(()) = sleep.poll(cx)
                {
                    this.sleep.set(None);
                    return Poll::Ready(Some(Err(crate::error::AioductError::WriteTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use std::task::{Context, Poll};

    #[tokio::test]
    async fn no_timeout_passes_through() {
        let t: Timeout<_, std::future::Ready<()>> = Timeout::NoTimeout {
            future: async { Ok::<i32, crate::error::AioductError>(42) },
        };
        let result = t.await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn with_timeout_completes_before_deadline() {
        let t = Timeout::WithTimeout {
            future: async { Ok::<i32, crate::error::AioductError>(42) },
            sleep: tokio::time::sleep(Duration::from_secs(10)),
        };
        let result = t.await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn with_timeout_fires_on_slow_future() {
        let t = Timeout::WithTimeout {
            future: async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok::<i32, crate::error::AioductError>(42)
            },
            sleep: tokio::time::sleep(Duration::from_millis(10)),
        };
        let result = t.await;
        assert!(matches!(result, Err(crate::error::AioductError::Timeout)));
    }

    #[tokio::test]
    async fn connect_timeout_maps_timeout_classification() {
        use crate::runtime::tokio_rt::TokioRuntime;

        let result = connect_timeout::<TokioRuntime, _, i32>(
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(42)
            },
            Some(Duration::from_millis(1)),
        )
        .await;

        assert!(matches!(
            result,
            Err(crate::error::AioductError::ConnectTimeout)
        ));
    }

    #[tokio::test]
    async fn read_timeout_body_end_stream() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Empty::new().map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_secs(1));
        assert!(body.is_end_stream());
    }

    #[tokio::test]
    async fn read_timeout_body_size_hint() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("hello")).map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_secs(1));
        assert_eq!(body.size_hint().exact(), Some(5));
    }

    #[tokio::test]
    async fn read_timeout_body_passes_data() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_secs(1));
        let mut boxed = Box::pin(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn read_timeout_body_fires_on_pending() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;

        struct PendingBody;

        impl http_body::Body for PendingBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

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

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(PendingBody);
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_millis(1));
        let mut boxed = Box::pin(body);

        tokio::time::sleep(Duration::from_millis(10)).await;

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = boxed.as_mut().poll_frame(&mut cx);

        tokio::time::sleep(Duration::from_millis(10)).await;
        let result = boxed.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(
                result,
                Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)))
            ),
            "expected ReadTimeout, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn read_timeout_with_response_body_send() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let resp_body = crate::response::ResponseBody::<crate::mode::SendMode>::from_boxed(inner);
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(resp_body, Duration::from_secs(1));
        let mut boxed = Box::pin(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn read_timeout_with_response_body_local_passes_data() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let local_body =
            crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
                http_body_util::Full::new(Bytes::from("local data"))
                    .map_err(|never| match never {}),
            ));
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(local_body, Duration::from_secs(1));
        let mut boxed = Box::pin(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("local data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn read_timeout_with_response_body_local_fires_on_pending() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;

        struct PendingLocalBody;
        impl http_body::Body for PendingLocalBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;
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

        let local_body = crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(
            Box::pin(PendingLocalBody),
        );
        let body = ReadTimeoutBody::<_, TokioRuntime>::new(local_body, Duration::from_millis(1));
        let mut boxed = Box::pin(body);

        tokio::time::sleep(Duration::from_millis(10)).await;

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = boxed.as_mut().poll_frame(&mut cx);

        tokio::time::sleep(Duration::from_millis(10)).await;
        let result = boxed.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(
                result,
                Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)))
            ),
            "expected ReadTimeout on local body, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn write_timeout_body_passes_data() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let body = WriteTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_secs(1));
        let mut boxed = Box::pin(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn write_timeout_body_fires_on_pending() {
        use crate::runtime::tokio_rt::TokioRuntime;
        use http_body::Body;

        struct PendingBody;

        impl http_body::Body for PendingBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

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

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(PendingBody);
        let body = WriteTimeoutBody::<_, TokioRuntime>::new(inner, Duration::from_millis(1));
        let mut boxed = Box::pin(body);

        tokio::time::sleep(Duration::from_millis(10)).await;

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = boxed.as_mut().poll_frame(&mut cx);

        tokio::time::sleep(Duration::from_millis(10)).await;
        let result = boxed.as_mut().poll_frame(&mut cx);
        assert!(
            matches!(
                result,
                Poll::Ready(Some(Err(crate::error::AioductError::WriteTimeout)))
            ),
            "expected WriteTimeout, got {:?}",
            result
        );
    }
}

/// Races a future against a deadline. Returns `Some(value)` if the future
/// completes first, or `None` if the deadline fires (timeout).
pub(crate) async fn race_deadline<F, S, T>(future: F, deadline: S) -> Option<T>
where
    F: Future<Output = T>,
    S: Future<Output = ()>,
{
    pin_project! {
        struct SelectLeft<F, S> {
            #[pin]
            left: F,
            #[pin]
            deadline: S,
        }
    }

    impl<F: Future<Output = T>, S: Future<Output = ()>, T> Future for SelectLeft<F, S> {
        type Output = Option<T>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let proj = self.project();
            if let Poll::Ready(val) = proj.left.poll(cx) {
                return Poll::Ready(Some(val));
            }
            if let Poll::Ready(()) = proj.deadline.poll(cx) {
                return Poll::Ready(None);
            }
            Poll::Pending
        }
    }

    SelectLeft {
        left: future,
        deadline,
    }
    .await
}
