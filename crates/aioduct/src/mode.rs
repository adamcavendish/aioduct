//! Execution mode markers distinguishing `Send` (poll-based) and `!Send`
//! (thread-local / completion-based) carriers under unified public types.

/// Execution mode for poll-based runtimes (`tokio`, `smol`) whose carriers are `Send`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SendMode;

/// Execution mode for completion-based runtimes (`compio`) whose carriers may be `!Send`.
///
/// Note that [`Response`](crate::Response) is parameterized by its body type
/// rather than the mode directly, so a local response has type
/// `Response<ResponseBody<LocalMode>>`.
///
/// `LocalMode` carriers are intentionally `!Send`:
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::ResponseBody<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::BodyStream<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::SseStream<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::Upgraded<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::RawUpgraded<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>(_: T) {}
/// fn check(resp: aioduct::Response<aioduct::ResponseBody<aioduct::LocalMode>>) {
///     assert_send(resp.upgrade());
/// }
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LocalMode;

pub(crate) mod sealed {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;

    use crate::error::AioductError;
    use crate::observer::{ChannelDetachReason, ChannelIoOperation, SseStatisticsSnapshot};

    pub trait BodyOwner: Unpin + 'static {
        fn fail(&self, error: &AioductError);
        fn finish_complete(&self);
        fn finish_handoff(&self);
    }

    pub trait SseSink: Unpin + 'static {
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            None
        }

        fn observes_body(&self) -> bool {
            false
        }

        fn body_complete(&mut self) {}
        fn body_error(&mut self, _error: &AioductError) {}
        fn error(&mut self, _error: &AioductError) {}
        fn end(&mut self) {}
    }

    pub trait ChannelSink: Unpin + 'static {
        fn is_active(&self) -> bool;
        fn read(&mut self, available: usize, delivered: usize);
        fn written(&mut self, accepted: usize);
        fn shutdown(&mut self);
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T>;
        fn detach(&mut self, reason: ChannelDetachReason);
    }

    #[repr(transparent)]
    pub struct SendResponseInner(pub(crate) crate::response::SendBodyInner);

    impl http_body::Body for SendResponseInner {
        type Data = Bytes;
        type Error = AioductError;

        #[inline]
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Pin::new(&mut self.0).poll_frame(cx)
        }

        #[inline]
        fn is_end_stream(&self) -> bool {
            self.0.is_end_stream()
        }

        #[inline]
        fn size_hint(&self) -> http_body::SizeHint {
            self.0.size_hint()
        }
    }

    #[repr(transparent)]
    pub struct LocalResponseInner(pub(crate) crate::body::RequestBodyLocal);

    impl http_body::Body for LocalResponseInner {
        type Data = Bytes;
        type Error = AioductError;

        #[inline]
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.0.as_mut().poll_frame(cx)
        }

        #[inline]
        fn is_end_stream(&self) -> bool {
            self.0.is_end_stream()
        }

        #[inline]
        fn size_hint(&self) -> http_body::SizeHint {
            self.0.size_hint()
        }
    }

    #[repr(transparent)]
    pub struct SendBodyOwner(pub(crate) crate::body::SendObservationHandle);

    impl BodyOwner for SendBodyOwner {
        #[inline]
        fn fail(&self, error: &AioductError) {
            self.0.fail(error);
        }

        #[inline]
        fn finish_complete(&self) {
            self.0.finish(crate::body::BodyEnd::Complete);
        }

        #[inline]
        fn finish_handoff(&self) {
            self.0.handoff();
        }
    }

    #[repr(transparent)]
    pub struct LocalBodyOwner(pub(crate) crate::body::LocalObservationHandle);

    impl BodyOwner for LocalBodyOwner {
        #[inline]
        fn fail(&self, error: &AioductError) {
            self.0.fail(error);
        }

        #[inline]
        fn finish_complete(&self) {
            self.0.finish(crate::body::BodyEnd::Complete);
        }

        #[inline]
        fn finish_handoff(&self) {
            self.0.handoff();
        }
    }

    #[repr(transparent)]
    #[derive(Default)]
    pub struct SendSseSlot(pub(crate) Option<Box<crate::sse::SendSseContinuation>>);

    impl SseSink for SendSseSlot {
        #[inline]
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            SseSink::statistics(&mut self.0)
        }

        #[inline]
        fn observes_body(&self) -> bool {
            SseSink::observes_body(&self.0)
        }

        #[inline]
        fn body_complete(&mut self) {
            SseSink::body_complete(&mut self.0);
        }

        #[inline]
        fn body_error(&mut self, error: &AioductError) {
            SseSink::body_error(&mut self.0, error);
        }

        #[inline]
        fn error(&mut self, error: &AioductError) {
            SseSink::error(&mut self.0, error);
        }

        #[inline]
        fn end(&mut self) {
            SseSink::end(&mut self.0);
        }
    }

    #[repr(transparent)]
    #[derive(Default)]
    pub struct LocalSseSlot(pub(crate) Option<Box<crate::sse::LocalSseContinuation>>);

    impl SseSink for LocalSseSlot {
        #[inline]
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            SseSink::statistics(&mut self.0)
        }

        #[inline]
        fn observes_body(&self) -> bool {
            SseSink::observes_body(&self.0)
        }

        #[inline]
        fn body_complete(&mut self) {
            SseSink::body_complete(&mut self.0);
        }

        #[inline]
        fn body_error(&mut self, error: &AioductError) {
            SseSink::body_error(&mut self.0, error);
        }

        #[inline]
        fn error(&mut self, error: &AioductError) {
            SseSink::error(&mut self.0, error);
        }

        #[inline]
        fn end(&mut self) {
            SseSink::end(&mut self.0);
        }
    }

    #[repr(transparent)]
    pub struct SendUpgradeIo(pub(crate) crate::upgrade::SendIo);

    impl hyper::rt::Read for SendUpgradeIo {
        #[inline]
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl hyper::rt::Write for SendUpgradeIo {
        #[inline]
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        #[inline]
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[repr(transparent)]
    pub struct LocalUpgradeIo(pub(crate) crate::upgrade::LocalIo);

    impl hyper::rt::Read for LocalUpgradeIo {
        #[inline]
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl hyper::rt::Write for LocalUpgradeIo {
        #[inline]
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        #[inline]
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[repr(transparent)]
    #[derive(Default)]
    pub struct SendChannelSlot(pub(crate) Option<Box<crate::upgrade::SendChannel>>);

    impl ChannelSink for SendChannelSlot {
        #[inline]
        fn is_active(&self) -> bool {
            self.0.is_some()
        }

        #[inline]
        fn read(&mut self, available: usize, delivered: usize) {
            if let Some(channel) = &mut self.0 {
                channel.read(available, delivered);
            }
        }

        #[inline]
        fn written(&mut self, accepted: usize) {
            if let Some(channel) = &mut self.0 {
                channel.written(accepted);
            }
        }

        #[inline]
        fn shutdown(&mut self) {
            if let Some(channel) = &mut self.0 {
                channel.shutdown();
            }
        }

        #[inline]
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T> {
            crate::upgrade::channel_io_error(&self.0, operation, error)
        }

        #[inline]
        fn detach(&mut self, reason: ChannelDetachReason) {
            if let Some(channel) = &mut self.0 {
                channel.detach(reason);
            }
        }
    }

    #[repr(transparent)]
    #[derive(Default)]
    pub struct LocalChannelSlot(pub(crate) Option<Box<crate::upgrade::LocalChannel>>);

    impl ChannelSink for LocalChannelSlot {
        #[inline]
        fn is_active(&self) -> bool {
            self.0.is_some()
        }

        #[inline]
        fn read(&mut self, available: usize, delivered: usize) {
            if let Some(channel) = &mut self.0 {
                channel.read(available, delivered);
            }
        }

        #[inline]
        fn written(&mut self, accepted: usize) {
            if let Some(channel) = &mut self.0 {
                channel.written(accepted);
            }
        }

        #[inline]
        fn shutdown(&mut self) {
            if let Some(channel) = &mut self.0 {
                channel.shutdown();
            }
        }

        #[inline]
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T> {
            crate::upgrade::channel_io_error(&self.0, operation, error)
        }

        #[inline]
        fn detach(&mut self, reason: ChannelDetachReason) {
            if let Some(channel) = &mut self.0 {
                channel.detach(reason);
            }
        }
    }

    #[repr(transparent)]
    pub struct PendingUpgradeToken(pub(crate) crate::upgrade::PendingUpgrade);

    #[allow(async_fn_in_trait)]
    pub trait Sealed: Copy + 'static {
        type ResponseBodyInner: http_body::Body<Data = Bytes, Error = AioductError>
            + Unpin
            + 'static;
        type BodyOwner: BodyOwner;
        type SseContinuation: SseSink + Default;
        type UpgradedIo: hyper::rt::Read + hyper::rt::Write + Unpin + 'static;
        type Channel: ChannelSink + Default;

        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation;

        async fn upgrade_response(
            response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError>
        where
            Self: super::ExecutionMode;
    }

    impl Sealed for super::SendMode {
        type ResponseBodyInner = SendResponseInner;
        type BodyOwner = SendBodyOwner;
        type SseContinuation = SendSseSlot;
        type UpgradedIo = SendUpgradeIo;
        type Channel = SendChannelSlot;

        #[inline]
        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation {
            SendSseSlot(crate::sse::SendSseContinuation::from_owner(owner.0))
        }

        async fn upgrade_response(
            mut response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError> {
            let pending = pending.map(|token| token.0);
            crate::upgrade::on_upgrade(&mut response, pending).await
        }
    }

    impl Sealed for super::LocalMode {
        type ResponseBodyInner = LocalResponseInner;
        type BodyOwner = LocalBodyOwner;
        type SseContinuation = LocalSseSlot;
        type UpgradedIo = LocalUpgradeIo;
        type Channel = LocalChannelSlot;

        #[inline]
        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation {
            LocalSseSlot(crate::sse::LocalSseContinuation::from_owner(owner.0))
        }

        async fn upgrade_response(
            mut response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError> {
            let pending = pending.map(|token| token.0);
            crate::upgrade::on_upgrade_local(&mut response, pending).await
        }
    }
}

/// Sealed execution mode implemented only for [`SendMode`] and [`LocalMode`].
///
/// Unified carrier types such as [`ResponseBody`](crate::ResponseBody),
/// [`BodyStream`](crate::BodyStream), [`SseStream`](crate::SseStream), and
/// [`Upgraded`](crate::Upgraded) default to [`SendMode`], preserving
/// compile-time `Send` guarantees for poll-based runtimes (`tokio`, `smol`)
/// while sharing the same public API with [`LocalMode`] (`compio`).
///
/// Downstream crates can write mode-generic helpers while keeping `Send` on
/// concrete [`SendMode`] instantiations:
///
/// ```no_run
/// # use aioduct::{ExecutionMode, Response, ResponseBody, SendMode};
/// async fn drain_or_upgrade<M: ExecutionMode>(
///     resp: Response<ResponseBody<M>>,
///     upgrade: bool,
/// ) -> Result<(), aioduct::AioductError> {
///     if upgrade {
///         let upgraded = resp.upgrade().await?;
///         let _raw = upgraded.into_inner();
///     } else {
///         let mut stream = resp.into_bytes_stream();
///         while let Some(_chunk) = stream.next().await.transpose()? {}
///     }
///     Ok(())
/// }
///
/// fn assert_send<T: Send>(_: T) {}
/// fn check(resp: Response) {
///     assert_send(drain_or_upgrade::<SendMode>(resp, true));
/// }
/// ```
///
/// Downstream crates cannot implement this trait:
///
/// ```compile_fail,E0277
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
/// struct CustomMode;
/// impl aioduct::ExecutionMode for CustomMode {}
/// ```
pub trait ExecutionMode:
    sealed::Sealed + Copy + std::fmt::Debug + Default + PartialEq + Eq + std::hash::Hash + 'static
{
}

impl ExecutionMode for SendMode {}
impl ExecutionMode for LocalMode {}

#[cfg(test)]
mod tests {
    use super::{LocalMode, SendMode};
    use crate::body::{BodyNext, BodyStream};
    use crate::response::{Response, ResponseBody};
    use crate::sse::{SseNext, SseStream};
    use crate::upgrade::{RawUpgraded, Upgraded};

    fn assert_send<T: Send>() {}
    fn assert_unpin<T: Unpin>() {}
    fn assert_send_val<T: Send>(_: &T) {}

    #[test]
    fn send_mode_carriers_are_send_and_unpin() {
        assert_send::<ResponseBody>();
        assert_send::<ResponseBody<SendMode>>();
        assert_send::<Response>();
        assert_send::<BodyStream>();
        assert_send::<BodyNext<'static>>();
        assert_send::<SseStream>();
        assert_send::<SseNext<'static>>();
        assert_send::<Upgraded>();
        assert_send::<RawUpgraded>();

        assert_unpin::<ResponseBody>();
        assert_unpin::<Response>();
        assert_unpin::<BodyStream>();
        assert_unpin::<BodyNext<'static>>();
        assert_unpin::<SseStream>();
        assert_unpin::<SseNext<'static>>();
        assert_unpin::<Upgraded>();
        assert_unpin::<RawUpgraded>();

        let check_upgrade_future = |resp: Response| {
            let fut = resp.upgrade();
            assert_send_val(&fut);
        };
        let _ = check_upgrade_future;
    }

    #[test]
    fn local_mode_carriers_are_unpin() {
        assert_unpin::<ResponseBody<LocalMode>>();
        assert_unpin::<Response<ResponseBody<LocalMode>>>();
        assert_unpin::<BodyStream<LocalMode>>();
        assert_unpin::<BodyNext<'static, LocalMode>>();
        assert_unpin::<SseStream<LocalMode>>();
        assert_unpin::<SseNext<'static, LocalMode>>();
        assert_unpin::<Upgraded<LocalMode>>();
        assert_unpin::<RawUpgraded<LocalMode>>();
    }
}
