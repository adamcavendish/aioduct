use std::pin::Pin;
use std::task::{Context, Poll};

use super::managed::ManagedIo;
use super::observation::{Handoff, HandoffMetadata};
use super::{PendingUpgrade, RawUpgraded, Upgraded};
use crate::error::AioductError;
use crate::mode::{
    LocalMode,
    sealed::{LocalChannelSlot, LocalUpgradeIo},
};
use crate::response::ResponseBody;

pub(crate) struct LocalBufferedIo {
    io: Box<dyn super::UpgradeIo>,
    read_buf: bytes::Bytes,
}

impl LocalBufferedIo {
    pub(super) fn new<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: bytes::Bytes,
    ) -> Self {
        Self {
            io: Box::new(io),
            // Drop any empty slice immediately so it never pins a larger HTTP/1 buffer.
            read_buf: if read_buf.is_empty() {
                bytes::Bytes::new()
            } else {
                read_buf
            },
        }
    }
}

impl hyper::rt::Read for LocalBufferedIo {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let to_copy = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..to_copy]);
            if to_copy == self.read_buf.len() {
                self.read_buf = bytes::Bytes::new();
            } else {
                bytes::Buf::advance(&mut self.read_buf, to_copy);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for LocalBufferedIo {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.io).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

pub(crate) struct LocalIo(LocalIoInner);

enum LocalIoInner {
    Managed(ManagedIo<LocalBufferedIo>),
    Hyper(hyper::upgrade::Upgraded),
    Buffered(LocalBufferedIo),
}

impl hyper::rt::Read for LocalIo {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_read(cx, buf),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_read(cx, buf),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for LocalIo {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_write(cx, buf),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_write(cx, buf),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_flush(cx),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_flush(cx),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            LocalIoInner::Managed(io) => Pin::new(io).poll_shutdown(cx),
            LocalIoInner::Hyper(io) => Pin::new(io).poll_shutdown(cx),
            LocalIoInner::Buffered(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

impl RawUpgraded<LocalMode> {
    pub(super) fn from_managed(io: ManagedIo<LocalBufferedIo>) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Managed(io))),
            close: None,
            _active_stream_permit: None,
        }
    }

    fn from_hyper(
        io: hyper::upgrade::Upgraded,
        permit: Option<crate::pool::ActiveStreamPermit>,
    ) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Hyper(io))),
            close: None,
            _active_stream_permit: permit,
        }
    }

    pub(super) fn new<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: bytes::Bytes,
    ) -> Self {
        Self {
            io: LocalUpgradeIo(LocalIo(LocalIoInner::Buffered(LocalBufferedIo::new(
                io, read_buf,
            )))),
            close: None,
            _active_stream_permit: None,
        }
    }
}

#[cfg(test)]
impl Upgraded<LocalMode> {
    fn new_local<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static>(
        io: T,
        read_buf: bytes::Bytes,
    ) -> Self {
        Self {
            inner: RawUpgraded::<LocalMode>::new(io, read_buf),
            continuation: LocalChannelSlot(None),
        }
    }
}

//= references/rfc/rfc9110.txt#section-15.2.2
//# The 101 (Switching Protocols) status code indicates that the server
//# understands and is willing to comply with the client's request, via
//# the Upgrade header field (Section 7.8), for a change in the
//# application protocol being used on this connection.  The server MUST
//# generate an Upgrade header field in the response that indicates which
//# protocol(s) will be in effect after this response.
pub(crate) async fn on_upgrade_local(
    response: &mut http::Response<ResponseBody<LocalMode>>,
    pending: Option<PendingUpgrade>,
) -> Result<Upgraded<LocalMode>, AioductError> {
    let mut handoff = response
        .extensions_mut()
        .remove::<HandoffMetadata>()
        .and_then(|metadata| {
            response
                .body()
                .channel_receiver()
                .map(|receiver| Handoff::start(receiver, metadata))
        });
    let result = match pending {
        Some(PendingUpgrade::H1Local(pending, close)) => pending.claim(close).await,
        Some(PendingUpgrade::H1Send(pending)) => pending
            .claim()
            .await
            .map(|io| RawUpgraded::<LocalMode>::new(io, bytes::Bytes::new())),
        Some(PendingUpgrade::H2 { upgrade, permit }) => upgrade
            .await
            .map(|io| RawUpgraded::<LocalMode>::from_hyper(io, permit))
            .map_err(|error| AioductError::Other(Box::new(error))),
        None if response
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .is_some() =>
        {
            hyper::upgrade::on(&mut *response)
                .await
                .map(|io| RawUpgraded::<LocalMode>::from_hyper(io, None))
                .map_err(|error| AioductError::Other(Box::new(error)))
        }
        None => Err(AioductError::Other("no upgrade handle available".into())),
    };
    let upgraded = match result {
        Ok(upgraded) => upgraded,
        Err(error) => {
            if let Some(handoff) = &mut handoff {
                handoff.resolved();
            }
            response.body().finish_error(&error);
            if let Some(handoff) = &mut handoff {
                handoff.failed(&error);
            }
            return Err(error);
        }
    };

    // The HTTP body observation ends at a successful protocol handoff. Any
    // subsequent read/write lifecycle belongs to the upgraded channel.
    if let Some(handoff) = &mut handoff {
        handoff.resolved();
    }
    response.body_mut().finish_handoff();
    let continuation = handoff.and_then(Handoff::succeeded);
    Ok(Upgraded {
        inner: upgraded,
        continuation: LocalChannelSlot(continuation),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::rc::Rc;

    struct MockIo {
        read_data: Vec<u8>,
        written: Vec<u8>,
    }

    impl MockIo {
        fn new(read_data: &[u8]) -> Self {
            Self {
                read_data: read_data.to_vec(),
                written: Vec::new(),
            }
        }
    }

    impl hyper::rt::Read for MockIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.read_data.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let to_copy = self.read_data.len().min(buf.remaining());
            let data: Vec<u8> = self.read_data.drain(..to_copy).collect();
            buf.put_slice(&data);
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for MockIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for MockIo {}

    #[tokio::test]
    async fn upgraded_local_drains_read_buf_first() {
        let buffered = bytes::Bytes::from_static(b"buffered-");
        let io = MockIo::new(b"stream");
        let mut upgraded = Upgraded::<LocalMode>::new_local(io, buffered);

        let mut out = [0u8; 64];
        let mut total = 0;

        let n = poll_fn(|cx| {
            let mut hbuf = hyper::rt::ReadBuf::new(&mut out[total..]);
            match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(hbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();
        total += n;

        let n = poll_fn(|cx| {
            let mut hbuf = hyper::rt::ReadBuf::new(&mut out[total..]);
            match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(hbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();
        total += n;

        assert_eq!(&out[..total], b"buffered-stream");
    }

    #[tokio::test]
    async fn upgraded_local_write_delegates() {
        let io = MockIo::new(b"");
        let mut upgraded = Upgraded::<LocalMode>::new_local(io, bytes::Bytes::new());

        let n = poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut upgraded), cx, b"hello"))
            .await
            .unwrap();
        assert_eq!(n, 5);
    }

    #[test]
    fn upgraded_local_debug() {
        let io = MockIo::new(b"");
        let upgraded = Upgraded::<LocalMode>::new_local(io, bytes::Bytes::new());
        let dbg = format!("{upgraded:?}");
        assert!(dbg.contains("Upgraded"));
        let raw = upgraded.into_inner();
        let raw_dbg = format!("{raw:?}");
        assert!(raw_dbg.contains("RawUpgraded"));
    }

    #[test]
    fn local_buffered_io_normalizes_empty_slice_and_drains_across_small_reads() {
        let empty_backing = bytes::Bytes::from(vec![b'a'; 64]);
        let mut empty_slice = empty_backing.clone();
        bytes::Buf::advance(&mut empty_slice, 64);
        assert!(empty_slice.is_empty());
        assert!(!empty_backing.is_unique());
        let mut normalized = Upgraded::<LocalMode>::new_local(MockIo::new(b"live"), empty_slice);
        assert!(
            empty_backing.is_unique(),
            "zero-length slice must drop backing Bytes immediately on construction"
        );

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut live_out = [0u8; 4];
        let mut lbuf = hyper::rt::ReadBuf::new(&mut live_out);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut normalized), &mut cx, lbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(lbuf.filled(), b"live");

        // Drain 6-byte buffered prefix 2 bytes at a time, then transition to live IO.
        let backing = bytes::Bytes::from(b"abcdef".to_vec());
        let mut upgraded = Upgraded::<LocalMode>::new_local(MockIo::new(b"XY"), backing.clone());
        assert!(!backing.is_unique());

        for (expected, should_release) in [(b"ab", false), (b"cd", false), (b"ef", true)] {
            let mut small = [0u8; 2];
            let mut hbuf = hyper::rt::ReadBuf::new(&mut small);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, hbuf.unfilled()),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(hbuf.filled(), expected);
            assert_eq!(backing.is_unique(), should_release);
        }

        let mut tail = [0u8; 4];
        let mut tbuf = hyper::rt::ReadBuf::new(&mut tail);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, tbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(tbuf.filled(), b"XY");

        let mut eof = [0u8; 4];
        let mut ebuf = hyper::rt::ReadBuf::new(&mut eof);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, ebuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert!(ebuf.filled().is_empty());
    }

    #[test]
    fn local_channel_propagates_pending_and_errors_and_suppresses_post_end_errors() {
        use crate::body::{BodyEnd, LocalBodyObserver};
        use crate::observer::{ChannelIoEvent, Interest};

        struct ScriptIo {
            read_steps: std::collections::VecDeque<Poll<std::io::Result<Vec<u8>>>>,
            write_steps: std::collections::VecDeque<Poll<std::io::Result<usize>>>,
            flush_steps: std::collections::VecDeque<Poll<std::io::Result<()>>>,
            shutdown_steps: std::collections::VecDeque<Poll<std::io::Result<()>>>,
        }

        impl hyper::rt::Read for ScriptIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.read_steps.pop_front().unwrap() {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(bytes)) => {
                        buf.put_slice(&bytes);
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }

        impl hyper::rt::Write for ScriptIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.write_steps.pop_front().unwrap()
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flush_steps.pop_front().unwrap()
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.shutdown_steps.pop_front().unwrap()
            }
        }

        #[derive(Default)]
        struct Obs(RefCell<Vec<String>>);
        impl LocalBodyObserver for Obs {
            fn on_body_end(&self, _: BodyEnd) {}
            fn sse_interest(&self) -> Interest {
                Interest::CHANNEL_BYTES
            }
            fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
                let tag = match event {
                    ChannelIoEvent::IoError { operation, .. } => format!("Err({operation:?})"),
                    ChannelIoEvent::ReadEof { read_bytes_so_far } => {
                        format!("ReadEof({read_bytes_so_far:?})")
                    }
                    ChannelIoEvent::WriteShutdown { write_bytes_so_far } => {
                        format!("WriteShutdown({write_bytes_so_far:?})")
                    }
                    ChannelIoEvent::Detached { .. } => "Detached".to_owned(),
                };
                self.0.borrow_mut().push(tag);
            }
        }

        let obs = Rc::new(Obs::default());
        let receiver: Rc<dyn LocalBodyObserver> = obs.clone();
        let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
        let io = ScriptIo {
            read_steps: [
                Poll::Pending,
                Poll::Ready(Err(std::io::Error::other("read-err"))),
                Poll::Ready(Ok(b"cd".to_vec())),
                Poll::Ready(Ok(Vec::new())),
                Poll::Ready(Err(std::io::Error::other("post-eof-read-err"))),
            ]
            .into(),
            write_steps: [
                Poll::Pending,
                Poll::Ready(Err(std::io::Error::other("write-err"))),
                Poll::Ready(Ok(3)),
                Poll::Ready(Err(std::io::Error::other("post-shutdown-write-err"))),
            ]
            .into(),
            flush_steps: [
                Poll::Pending,
                Poll::Ready(Err(std::io::Error::other("flush-err"))),
                Poll::Ready(Ok(())),
            ]
            .into(),
            shutdown_steps: [
                Poll::Pending,
                Poll::Ready(Err(std::io::Error::other("shutdown-err"))),
                Poll::Ready(Ok(())),
            ]
            .into(),
        };

        let mut upgraded = Upgraded {
            inner: RawUpgraded::<LocalMode>::new(io, bytes::Bytes::from_static(b"ab")),
            continuation: LocalChannelSlot(Some(Box::new(channel))),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut out = [0u8; 8];

        // Drain buffered "ab", hit Pending, hit Read Err, read "cd", hit ReadEof, then post-EOF Err.
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(b.filled(), b"ab");
        }
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Pending
            ));
        }
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Ready(Err(_))
            ));
        }
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(b.filled(), b"cd");
        }
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Ready(Ok(()))
            ));
            assert!(b.filled().is_empty());
        }
        {
            let mut b = hyper::rt::ReadBuf::new(&mut out);
            assert!(matches!(
                hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, b.unfilled()),
                Poll::Ready(Err(_))
            ));
        }

        // Write/Flush/Shutdown: Pending, Err, Ok, then post-shutdown Write Err (suppressed).
        assert!(matches!(
            hyper::rt::Write::poll_write(Pin::new(&mut upgraded), &mut cx, b"xyz"),
            Poll::Pending
        ));
        assert!(matches!(
            hyper::rt::Write::poll_write(Pin::new(&mut upgraded), &mut cx, b"xyz"),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_write(Pin::new(&mut upgraded), &mut cx, b"xyz"),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_flush(Pin::new(&mut upgraded), &mut cx),
            Poll::Pending
        ));
        assert!(matches!(
            hyper::rt::Write::poll_flush(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_flush(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx),
            Poll::Pending
        ));
        assert!(matches!(
            hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_write(Pin::new(&mut upgraded), &mut cx, b"!"),
            Poll::Ready(Err(_))
        ));

        let _raw = upgraded.into_inner();
        assert_eq!(
            *obs.0.borrow(),
            vec![
                "Err(Read)",
                "ReadEof(Some(4))",
                "Err(Write)",
                "Err(Flush)",
                "Err(Shutdown)",
                "WriteShutdown(Some(3))",
            ]
        );
    }

    #[test]
    fn local_io_releases_read_buf_allocation_when_drained() {
        let backing = bytes::Bytes::from(vec![b'x'; 64]);
        let mut upgraded = Upgraded::<LocalMode>::new_local(MockIo::new(b"live"), backing.clone());
        assert!(!backing.is_unique());

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut zero = [];
        let mut zero_buf = hyper::rt::ReadBuf::new(&mut zero);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, zero_buf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert!(
            !backing.is_unique(),
            "zero-byte read must not drop unread bytes"
        );

        let mut out = [0u8; 64];
        let mut hbuf = hyper::rt::ReadBuf::new(&mut out);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, hbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf.filled().len(), 64);
        assert!(
            backing.is_unique(),
            "drained read_buf must release its backing Bytes allocation"
        );
    }

    #[test]
    fn hyper_read_write_with_active_local_channel_suppresses_detached_after_both_ends() {
        use crate::body::{BodyEnd, LocalBodyObserver};
        use crate::observer::{ChannelIoEvent, Interest};

        #[derive(Default)]
        struct Obs(RefCell<Vec<String>>);

        impl LocalBodyObserver for Obs {
            fn on_body_end(&self, _: BodyEnd) {}
            fn sse_interest(&self) -> Interest {
                Interest::CHANNEL_BYTES
            }
            fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
                self.0.borrow_mut().push(format!("{event:?}"));
            }
        }

        let obs = Rc::new(Obs::default());
        let receiver: Rc<dyn LocalBodyObserver> = obs.clone();
        let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
        let mut upgraded = Upgraded {
            inner: RawUpgraded::<LocalMode>::new(
                MockIo::new(b"ef"),
                bytes::Bytes::from_static(b"abcd"),
            ),
            continuation: LocalChannelSlot(Some(Box::new(channel))),
        };

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut zero = [];
        let mut zbuf = hyper::rt::ReadBuf::new(&mut zero);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, zbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert!(obs.0.borrow().is_empty());

        let mut out = [0u8; 8];
        let mut hbuf = hyper::rt::ReadBuf::new(&mut out);
        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, hbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf.filled(), b"abcd");

        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, hbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf.filled(), b"abcdef");

        assert!(matches!(
            hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, hbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf.filled(), b"abcdef");

        assert!(matches!(
            hyper::rt::Write::poll_write(Pin::new(&mut upgraded), &mut cx, b"hi"),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Ok(()))
        ));

        let _raw = upgraded.into_inner();
        let events = obs.0.borrow();
        assert_eq!(events.len(), 2);
        assert!(events[0].contains("ReadEof") && events[0].contains("Some(6)"));
        assert!(events[1].contains("WriteShutdown") && events[1].contains("Some(2)"));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_read_buf_partial_init_with_active_channel_is_sound() {
        use std::mem::MaybeUninit;

        use crate::body::{BodyEnd, LocalBodyObserver};
        use crate::observer::{ChannelIoEvent, Interest};

        #[derive(Default)]
        struct Obs(RefCell<Vec<String>>);

        impl LocalBodyObserver for Obs {
            fn on_body_end(&self, _: BodyEnd) {}
            fn sse_interest(&self) -> Interest {
                Interest::CHANNEL_BYTES
            }
            fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
                self.0.borrow_mut().push(format!("{event:?}"));
            }
        }

        let obs = Rc::new(Obs::default());
        let receiver: Rc<dyn LocalBodyObserver> = obs.clone();
        let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
        let mut upgraded = Upgraded {
            inner: RawUpgraded::<LocalMode>::new(
                MockIo::new(b"ef"),
                bytes::Bytes::from_static(b"abcd"),
            ),
            continuation: LocalChannelSlot(Some(Box::new(channel))),
        };

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut backing = [MaybeUninit::<u8>::uninit(); 8];
        let mut rbuf = tokio::io::ReadBuf::uninit(&mut backing);
        let mut empty = tokio::io::ReadBuf::new(&mut []);
        assert!(matches!(
            tokio::io::AsyncRead::poll_read(Pin::new(&mut upgraded), &mut cx, &mut empty),
            Poll::Ready(Ok(()))
        ));
        assert!(obs.0.borrow().is_empty());

        assert!(matches!(
            tokio::io::AsyncRead::poll_read(Pin::new(&mut upgraded), &mut cx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"abcd");

        assert!(matches!(
            tokio::io::AsyncRead::poll_read(Pin::new(&mut upgraded), &mut cx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"abcdef");

        assert!(matches!(
            tokio::io::AsyncRead::poll_read(Pin::new(&mut upgraded), &mut cx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"abcdef");

        assert!(matches!(
            tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut upgraded), &mut cx),
            Poll::Ready(Ok(()))
        ));

        let _raw = upgraded.into_inner();
        let events = obs.0.borrow();
        assert_eq!(events.len(), 2);
        assert!(events[0].contains("ReadEof") && events[0].contains("Some(6)"));
        assert!(events[1].contains("WriteShutdown") && events[1].contains("Some(0)"));
    }
}
