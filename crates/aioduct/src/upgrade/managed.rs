#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use atomic_waker::AtomicWaker;
use parking_lot::Mutex;
use std::future::pending;
use std::io;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error, total_io_slice_len};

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
        op: impl FnOnce(&mut T, &mut Context<'_>) -> Poll<io::Result<U>>,
    ) -> Poll<io::Result<U>> {
        let owner = self.0.upgrade().ok_or_else(closed)?;
        let result = op(&mut owner.io.lock(), cx);
        let wake = waker(&owner);
        if result.is_pending() {
            wake.register(cx.waker());
        } else {
            wake.take();
        }
        result
    }
}

impl<T: PollRead> PollRead for ManagedIo<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        self.poll(cx, |owner| &owner.reader, |io, cx| io.poll_read(cx, buf))
    }
}

impl<T: PollWrite> PollWrite for ManagedIo<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.poll(cx, |owner| &owner.writer, |io, cx| io.poll_write(cx, buf))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |owner| &owner.writer, PollWrite::poll_flush)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |owner| &owner.writer, PollWrite::poll_shutdown)
    }

    fn is_write_vectored(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|owner| owner.io.lock().is_write_vectored())
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if total_io_slice_len(bufs) == 0 {
            return Poll::Ready(Ok(0));
        }
        self.poll(
            cx,
            |owner| &owner.writer,
            |io, cx| io.poll_write_vectored(cx, bufs),
        )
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
        impl PollRead for InPoll {
            fn poll_read(
                &mut self,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<ReadStatus>> {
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
            assert!(io.poll_read(&mut cx, &mut byte).is_pending());
            notified.recv_timeout(timeout).unwrap();
            let Poll::Ready(Err(error)) = io.poll_read(&mut cx, &mut byte) else {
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

    #[test]
    fn empty_read_and_write_enforce_contract_without_clearing_wakers_or_revocation_errors() {
        struct PendingStream;
        impl PollRead for PendingStream {
            fn poll_read(
                &mut self,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<ReadStatus>> {
                Poll::Pending
            }
        }
        impl PollWrite for PendingStream {
            fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        struct CountWake(std::sync::atomic::AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let (mut io, owner) = ManagedIo::new(PendingStream);
        let read_wakes = Arc::new(CountWake(std::sync::atomic::AtomicUsize::new(0)));
        let write_wakes = Arc::new(CountWake(std::sync::atomic::AtomicUsize::new(0)));
        let read_waker = Waker::from(Arc::clone(&read_wakes));
        let write_waker = Waker::from(Arc::clone(&write_wakes));
        let mut rcx = Context::from_waker(&read_waker);
        let mut wcx = Context::from_waker(&write_waker);
        let mut noop = Context::from_waker(Waker::noop());

        // Register reader and writer wakers via non-empty Pending polls.
        let mut one = [0u8; 1];
        assert!(io.poll_read(&mut rcx, &mut one).is_pending());
        assert!(io.poll_write(&mut wcx, b"a").is_pending());

        // Empty read / write / vectored write must short-circuit without clearing wakers.
        let Poll::Ready(Err(err)) = io.poll_read(&mut noop, &mut []) else {
            panic!("empty read must fail with InvalidInput");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(io.poll_write(&mut noop, &[]), Poll::Ready(Ok(0))));
        assert!(matches!(
            io.poll_write_vectored(&mut noop, &[io::IoSlice::new(&[])]),
            Poll::Ready(Ok(0))
        ));

        // Dropping the owner must still wake both previously registered wakers.
        drop(owner);
        assert_eq!(read_wakes.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(write_wakes.0.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Once revoked, empty read still reports InvalidInput and empty writes still return Ok(0),
        // while non-empty polls report NotConnected.
        let Poll::Ready(Err(err)) = io.poll_read(&mut noop, &mut []) else {
            panic!("revoked empty read must still fail with InvalidInput");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(io.poll_write(&mut noop, &[]), Poll::Ready(Ok(0))));
        assert!(matches!(
            io.poll_write_vectored(&mut noop, &[io::IoSlice::new(&[])]),
            Poll::Ready(Ok(0))
        ));
        let Poll::Ready(Err(err)) = io.poll_write(&mut noop, b"a") else {
            panic!("revoked non-empty write must fail with NotConnected");
        };
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }
}
