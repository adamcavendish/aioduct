#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use atomic_waker::AtomicWaker;
use hyper::rt::{Read, ReadBufCursor, Write};
use parking_lot::Mutex;
use std::future::pending;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "HTTP/1 upgrade is closed")
}

struct Owner<T> {
    io: Mutex<T>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl<T> Drop for Owner<T> {
    fn drop(&mut self) {
        self.reader.wake();
        self.writer.wake();
    }
}

pub struct ManagedIo<T>(Weak<Owner<T>>);

impl<T> ManagedIo<T> {
    /// The registered driver holds the only long-lived strong reference.
    /// Each poll borrows one through waker registration. Revocation can
    /// never destroy I/O under a poll, even on another thread.
    pub fn new(io: T) -> (Self, impl Future<Output = ()> + use<T>) {
        let owner = Arc::new(Owner {
            io: Mutex::new(io),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        });
        (Self(Arc::downgrade(&owner)), async move {
            pending::<()>().await;
            drop(owner);
        })
    }

    fn poll<U>(
        &mut self,
        cx: &mut Context<'_>,
        waker: fn(&Owner<T>) -> &AtomicWaker,
        op: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<U>>,
    ) -> Poll<io::Result<U>>
    where
        T: Unpin,
    {
        let owner = self.0.upgrade().ok_or_else(closed)?;
        let result = op(Pin::new(&mut *owner.io.lock()), cx);
        let wake = waker(&owner);
        if result.is_pending() {
            wake.register(cx.waker());
        } else {
            wake.take();
        }
        result
    }
}

impl<T: Read + Unpin> Read for ManagedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll(cx, |owner| &owner.reader, |io, cx| io.poll_read(cx, buf))
    }
}

impl<T: Write + Unpin> Write for ManagedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx, |owner| &owner.writer, |io, cx| io.poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |owner| &owner.writer, Write::poll_flush)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |owner| &owner.writer, Write::poll_shutdown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::task::{Wake, Waker};
    use std::time::Duration;

    #[test]
    fn retirement_during_a_poll_preserves_io_and_wakes_the_pending_reader() {
        let timeout = Duration::from_secs(3);
        let (entered, polling) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let (disposed, disposal) = mpsc::channel();
        struct InPoll(mpsc::Sender<()>, mpsc::Receiver<()>, mpsc::Sender<()>);
        impl Read for InPoll {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                self.0.send(()).unwrap();
                self.1.recv_timeout(Duration::from_secs(3)).unwrap();
                Poll::Pending
            }
        }
        impl Drop for InPoll {
            fn drop(&mut self) {
                let _ = self.2.send(());
            }
        }

        struct Signal(mpsc::Sender<()>);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                let _ = self.0.send(());
            }
        }

        let (mut io, owner) = ManagedIo::new(InPoll(entered, paused, disposed));
        let reader = std::thread::spawn(move || {
            let (notify, notified) = mpsc::channel();
            let waker = Waker::from(Arc::new(Signal(notify)));
            let mut cx = Context::from_waker(&waker);
            let mut byte = [0];
            let mut buf = hyper::rt::ReadBuf::new(&mut byte);
            assert!(
                Pin::new(&mut io)
                    .poll_read(&mut cx, buf.unfilled())
                    .is_pending()
            );
            notified.recv_timeout(timeout).unwrap();
            let Poll::Ready(Err(error)) = Pin::new(&mut io).poll_read(&mut cx, buf.unfilled())
            else {
                panic!("revoked handle still has I/O");
            };
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        });
        polling.recv_timeout(timeout).unwrap();
        drop(owner);
        assert_eq!(disposal.try_recv(), Err(mpsc::TryRecvError::Empty));
        resume.send(()).unwrap();
        disposal.recv_timeout(timeout).unwrap();
        reader.join().unwrap();
    }
}
