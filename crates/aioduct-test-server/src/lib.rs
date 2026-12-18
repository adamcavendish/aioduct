pub mod counting;
pub mod h1;
pub mod h2;
#[cfg(feature = "http3")]
pub mod h3;
pub mod raw;
pub mod stale;
#[cfg(feature = "rustls")]
pub mod tls;
pub mod upgrade;

pub use counting::ConnectionCounter;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use hyper::rt::{self, Read, Write};
use tokio::runtime::{Builder, Runtime};

pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

trait ErasedHandlerObj<Req, Res>: Send + 'static {
    fn clone_box(&self) -> Box<dyn ErasedHandlerObj<Req, Res>>;
    fn call(&self, req: Req) -> BoxFuture<Res>;
}

struct FnHandler<F>(F);

impl<F, Fut, Req, Res> ErasedHandlerObj<Req, Res> for FnHandler<F>
where
    F: Fn(Req) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Res> + Send,
    Req: Send + 'static,
    Res: 'static,
{
    fn clone_box(&self) -> Box<dyn ErasedHandlerObj<Req, Res>> {
        Box::new(Self(self.0.clone()))
    }

    fn call(&self, req: Req) -> BoxFuture<Res> {
        let handler = self.0.clone();
        Box::pin(async move { handler(req).await })
    }
}

/// Type-erased cloneable async handler used to keep test-server internals
/// monomorphic across callers.
pub(crate) struct ErasedHandler<Req, Res>(Box<dyn ErasedHandlerObj<Req, Res>>);

impl<Req: Send + 'static, Res: 'static> ErasedHandler<Req, Res> {
    pub(crate) fn new<F, Fut>(handler: F) -> Self
    where
        F: Fn(Req) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = Res> + Send,
    {
        Self(Box::new(FnHandler(handler)))
    }

    pub(crate) fn call(&self, req: Req) -> BoxFuture<Res> {
        self.0.call(req)
    }
}

impl<Req: 'static, Res: 'static> Clone for ErasedHandler<Req, Res> {
    fn clone(&self) -> Self {
        Self(self.0.clone_box())
    }
}

/// Keep the loopback peers alive independently of the client executor.
pub fn peer_runtime() -> &'static Runtime {
    static PEERS: OnceLock<Runtime> = OnceLock::new();
    PEERS.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    })
}

#[derive(Clone)]
pub struct TokioExec;

impl<F> hyper::rt::Executor<F> for TokioExec
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

pin_project_lite::pin_project! {
    pub struct TokioIo<T> {
        #[pin]
        inner: T,
    }
}

impl<T> TokioIo<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T> Read for TokioIo<T>
where
    T: tokio::io::AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(self.project().inner, cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T> Write for TokioIo<T>
where
    T: tokio::io::AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(self.project().inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(self.project().inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(self.project().inner, cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write_vectored(self.project().inner, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        tokio::io::AsyncWrite::is_write_vectored(&self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::ErasedHandler;

    #[tokio::test]
    async fn erased_handler_supports_send_clone_non_sync_capture() {
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let handler = ErasedHandler::new(move |value: usize| {
            let tx = tx.clone();
            async move {
                tx.send(value).unwrap();
                value * 2
            }
        });

        let cloned = handler.clone();
        assert_eq!(handler.call(3).await, 6);
        assert_eq!(cloned.call(4).await, 8);
        assert_eq!(rx.recv().unwrap(), 3);
        assert_eq!(rx.recv().unwrap(), 4);
    }
}
