use std::sync::{Arc, Mutex};

use super::*;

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

impl PollRead for MockIo {
    fn poll_read(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        if self.read_data.is_empty() {
            return Poll::Ready(Ok(ReadStatus::Eof));
        }
        let to_copy = self.read_data.len().min(buf.len());
        let data: Vec<u8> = self.read_data.drain(..to_copy).collect();
        buf[..to_copy].copy_from_slice(&data);
        Poll::Ready(Ok(ReadStatus::Bytes(to_copy)))
    }
}

impl PollWrite for MockIo {
    fn poll_write(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn upgraded_local_drains_read_buf_first() {
    let buffered = Bytes::from_static(b"buffered-");
    let io = MockIo::new(b"stream");
    let mut upgraded = Upgraded::<LocalMode>::new_local(io, buffered);
    let mut cx = Context::from_waker(std::task::Waker::noop());

    let mut out = [0u8; 64];
    let mut total = 0;

    match upgraded.poll_read(&mut cx, &mut out[total..]) {
        Poll::Ready(Ok(ReadStatus::Bytes(n))) => total += n,
        other => panic!("expected Bytes, got {other:?}"),
    }

    match upgraded.poll_read(&mut cx, &mut out[total..]) {
        Poll::Ready(Ok(ReadStatus::Bytes(n))) => total += n,
        other => panic!("expected Bytes, got {other:?}"),
    }

    assert_eq!(&out[..total], b"buffered-stream");
}

#[test]
fn upgraded_local_write_delegates() {
    let io = MockIo::new(b"");
    let mut upgraded = Upgraded::<LocalMode>::new_local(io, Bytes::new());
    let mut cx = Context::from_waker(std::task::Waker::noop());

    assert!(matches!(
        upgraded.poll_write(&mut cx, b"hello"),
        Poll::Ready(Ok(5))
    ));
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
    assert!(matches!(
        normalized.poll_read(&mut cx, &mut live_out),
        Poll::Ready(Ok(ReadStatus::Bytes(4)))
    ));
    assert_eq!(&live_out, b"live");

    // Drain 6-byte buffered prefix 2 bytes at a time, then transition to live IO.
    let backing = bytes::Bytes::from(b"abcdef".to_vec());
    let mut upgraded = Upgraded::<LocalMode>::new_local(MockIo::new(b"XY"), backing.clone());
    assert!(!backing.is_unique());

    for (expected, should_release) in [(b"ab", false), (b"cd", false), (b"ef", true)] {
        let mut small = [0u8; 2];
        assert!(matches!(
            upgraded.poll_read(&mut cx, &mut small),
            Poll::Ready(Ok(ReadStatus::Bytes(2)))
        ));
        assert_eq!(&small, expected);
        assert_eq!(backing.is_unique(), should_release);
    }

    let mut tail = [0u8; 4];
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut tail),
        Poll::Ready(Ok(ReadStatus::Bytes(2)))
    ));
    assert_eq!(&tail[..2], b"XY");

    let mut eof = [0u8; 4];
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut eof),
        Poll::Ready(Ok(ReadStatus::Eof))
    ));
}

#[test]
fn local_channel_propagates_pending_and_errors_and_suppresses_post_end_errors() {
    use crate::body::{BodyEnd, BodyObserver};
    use crate::observer::{ChannelIoEvent, Interest};

    struct ScriptIo {
        read_steps: std::collections::VecDeque<Poll<std::io::Result<Vec<u8>>>>,
        write_steps: std::collections::VecDeque<Poll<std::io::Result<usize>>>,
        flush_steps: std::collections::VecDeque<Poll<std::io::Result<()>>>,
        shutdown_steps: std::collections::VecDeque<Poll<std::io::Result<()>>>,
    }

    impl PollRead for ScriptIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            match self.read_steps.pop_front().unwrap() {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(bytes)) if bytes.is_empty() => Poll::Ready(Ok(ReadStatus::Eof)),
                Poll::Ready(Ok(bytes)) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Poll::Ready(Ok(ReadStatus::Bytes(n)))
                }
            }
        }
    }

    impl PollWrite for ScriptIo {
        fn poll_write(
            &mut self,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.write_steps.pop_front().unwrap()
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flush_steps.pop_front().unwrap()
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.shutdown_steps.pop_front().unwrap()
        }
    }

    #[derive(Default)]
    struct Obs(Mutex<Vec<String>>);
    impl BodyObserver for Obs {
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
            self.0.lock().unwrap().push(tag);
        }
    }

    let obs = Arc::new(Obs::default());
    let receiver: Arc<dyn BodyObserver> = obs.clone();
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
        continuation: Some(Box::new(channel)),
    };
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut out = [0u8; 8];

    // Drain buffered "ab", hit Pending, hit Read Err, read "cd", hit ReadEof, then post-EOF Err.
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Ok(ReadStatus::Bytes(2)))
    ));
    assert_eq!(&out[..2], b"ab");

    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Pending
    ));
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Ok(ReadStatus::Bytes(2)))
    ));
    assert_eq!(&out[..2], b"cd");

    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Ok(ReadStatus::Eof))
    ));
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Err(_))
    ));

    // Write/Flush/Shutdown: Pending, Err, Ok, then post-shutdown Write Err (suppressed).
    assert!(matches!(
        upgraded.poll_write(&mut cx, b"xyz"),
        Poll::Pending
    ));
    assert!(matches!(
        upgraded.poll_write(&mut cx, b"xyz"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        upgraded.poll_write(&mut cx, b"xyz"),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(upgraded.poll_flush(&mut cx), Poll::Pending));
    assert!(matches!(upgraded.poll_flush(&mut cx), Poll::Ready(Err(_))));
    assert!(matches!(upgraded.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(upgraded.poll_shutdown(&mut cx), Poll::Pending));
    assert!(matches!(
        upgraded.poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        upgraded.poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        upgraded.poll_write(&mut cx, b"!"),
        Poll::Ready(Err(_))
    ));

    let _raw = upgraded.into_inner();
    assert_eq!(
        *obs.0.lock().unwrap(),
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
    let err = match upgraded.poll_read(&mut cx, &mut []) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected InvalidInput for empty read buf, got {other:?}"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        !backing.is_unique(),
        "empty-buffer read must not drop unread bytes"
    );

    let mut out = [0u8; 64];
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Ok(ReadStatus::Bytes(64)))
    ));
    assert!(
        backing.is_unique(),
        "drained read_buf must release its backing Bytes allocation"
    );
}

#[test]
fn poll_read_write_with_active_local_channel_suppresses_detached_after_both_ends() {
    use crate::body::{BodyEnd, BodyObserver};
    use crate::observer::{ChannelIoEvent, Interest};

    #[derive(Default)]
    struct Obs(Mutex<Vec<String>>);

    impl BodyObserver for Obs {
        fn on_body_end(&self, _: BodyEnd) {}
        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_BYTES
        }
        fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
            self.0.lock().unwrap().push(format!("{event:?}"));
        }
    }

    let obs = Arc::new(Obs::default());
    let receiver: Arc<dyn BodyObserver> = obs.clone();
    let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
    let mut upgraded = Upgraded {
        inner: RawUpgraded::<LocalMode>::new(
            MockIo::new(b"ef"),
            bytes::Bytes::from_static(b"abcd"),
        ),
        continuation: Some(Box::new(channel)),
    };

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let err = match upgraded.poll_read(&mut cx, &mut []) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected InvalidInput for empty read buf, got {other:?}"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(obs.0.lock().unwrap().is_empty());

    let mut out = [0u8; 8];
    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out),
        Poll::Ready(Ok(ReadStatus::Bytes(4)))
    ));
    assert_eq!(&out[..4], b"abcd");

    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out[4..]),
        Poll::Ready(Ok(ReadStatus::Bytes(2)))
    ));
    assert_eq!(&out[..6], b"abcdef");

    assert!(matches!(
        upgraded.poll_read(&mut cx, &mut out[6..]),
        Poll::Ready(Ok(ReadStatus::Eof))
    ));

    assert!(matches!(
        upgraded.poll_write(&mut cx, b"hi"),
        Poll::Ready(Ok(2))
    ));
    assert!(matches!(
        upgraded.poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));

    let _raw = upgraded.into_inner();
    let events = obs.0.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[0].contains("ReadEof") && events[0].contains("Some(6)"));
    assert!(events[1].contains("WriteShutdown") && events[1].contains("Some(2)"));
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_read_buf_partial_init_with_active_channel_is_sound() {
    use std::mem::MaybeUninit;
    use std::pin::Pin;

    use crate::body::{BodyEnd, BodyObserver};
    use crate::observer::{ChannelIoEvent, Interest};

    #[derive(Default)]
    struct Obs(Mutex<Vec<String>>);

    impl BodyObserver for Obs {
        fn on_body_end(&self, _: BodyEnd) {}
        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_BYTES
        }
        fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
            self.0.lock().unwrap().push(format!("{event:?}"));
        }
    }

    let obs = Arc::new(Obs::default());
    let receiver: Arc<dyn BodyObserver> = obs.clone();
    let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
    let mut upgraded = Upgraded {
        inner: RawUpgraded::<LocalMode>::new(
            MockIo::new(b"ef"),
            bytes::Bytes::from_static(b"abcd"),
        ),
        continuation: Some(Box::new(channel)),
    };

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut backing = [MaybeUninit::<u8>::uninit(); 8];
    let mut rbuf = tokio::io::ReadBuf::uninit(&mut backing);
    let mut empty = tokio::io::ReadBuf::new(&mut []);
    assert!(matches!(
        tokio::io::AsyncRead::poll_read(Pin::new(&mut upgraded), &mut cx, &mut empty),
        Poll::Ready(Ok(()))
    ));
    assert!(obs.0.lock().unwrap().is_empty());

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
    let events = obs.0.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[0].contains("ReadEof") && events[0].contains("Some(6)"));
    assert!(events[1].contains("WriteShutdown") && events[1].contains("Some(0)"));
}

#[test]
fn upgraded_short_circuits_empty_writes_and_rejects_invalid_read_status() {
    use crate::body::BodyObserver;
    use crate::observer::{ChannelIoEvent, Interest};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Obs(Mutex<Vec<String>>);
    impl BodyObserver for Obs {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}
        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_LIFECYCLE | Interest::CHANNEL_BYTES
        }
        fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
            self.0.lock().unwrap().push(format!("{event:?}"));
        }
    }

    struct BadStream(ReadStatus);
    impl PollRead for BadStream {
        fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
            Poll::Ready(Ok(self.0))
        }
    }
    impl PollWrite for BadStream {
        fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "revoked")))
        }
        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_write_vectored(
            &mut self,
            _: &mut Context<'_>,
            _: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "revoked")))
        }
    }

    let mut cx = Context::from_waker(std::task::Waker::noop());
    for bad in [ReadStatus::Bytes(0), ReadStatus::Bytes(5)] {
        let obs = Arc::new(Obs::default());
        let receiver: Arc<dyn BodyObserver> = obs.clone();
        let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
        let mut upgraded = Upgraded {
            inner: RawUpgraded::<LocalMode>::new(BadStream(bad), bytes::Bytes::new()),
            continuation: Some(Box::new(channel)),
        };

        // Empty writes must short-circuit with Ok(0) without emitting IoError.
        assert!(matches!(
            upgraded.poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            upgraded.poll_write_vectored(&mut cx, &[io::IoSlice::new(&[])]),
            Poll::Ready(Ok(0))
        ));
        assert!(obs.0.lock().unwrap().is_empty());

        // Invalid ReadStatus must surface InvalidData and record IoError with 0 read bytes.
        let mut buf = [0u8; 4];
        let Poll::Ready(Err(err)) = upgraded.poll_read(&mut cx, &mut buf) else {
            panic!("expected InvalidData for {bad:?}");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let events = obs.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(
            events[0].contains("IoError") && events[0].contains("read_bytes_so_far: Some(0)"),
            "unexpected event: {:?}",
            events[0]
        );
        drop(events);
        let _ = upgraded.into_inner();
    }
}

#[test]
fn upgraded_and_raw_reject_invalid_write_lengths() {
    use crate::body::BodyObserver;
    use crate::observer::{ChannelIoEvent, Interest};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Obs(Mutex<Vec<String>>);
    impl BodyObserver for Obs {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}
        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_LIFECYCLE | Interest::CHANNEL_BYTES
        }
        fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
            self.0.lock().unwrap().push(format!("{event:?}"));
        }
    }

    struct BadWriter(usize);
    impl PollRead for BadWriter {
        fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
            Poll::Ready(Ok(ReadStatus::Eof))
        }
    }
    impl PollWrite for BadWriter {
        fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }
        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_write_vectored(
            &mut self,
            _: &mut Context<'_>,
            _: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }
    }

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let slices = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cd")];
    for (bad, expected) in [
        (0, io::ErrorKind::WriteZero),
        (5, io::ErrorKind::InvalidData),
    ] {
        // Upgraded<LocalMode> rejects invalid write counts and reports IoError with 0 write bytes.
        let obs = Arc::new(Obs::default());
        let receiver: Arc<dyn BodyObserver> = obs.clone();
        let channel = crate::upgrade::observation::Channel::new_for_test(&receiver);
        let mut upgraded = Upgraded {
            inner: RawUpgraded::<LocalMode>::new(BadWriter(bad), bytes::Bytes::new()),
            continuation: Some(Box::new(channel)),
        };

        let Poll::Ready(Err(err)) = upgraded.poll_write(&mut cx, b"abcd") else {
            panic!("expected {expected:?} for Upgraded::poll_write({bad})");
        };
        assert_eq!(err.kind(), expected);
        let Poll::Ready(Err(err)) = upgraded.poll_write_vectored(&mut cx, &slices) else {
            panic!("expected {expected:?} for Upgraded::poll_write_vectored({bad})");
        };
        assert_eq!(err.kind(), expected);

        let events = obs.0.lock().unwrap();
        assert_eq!(events.len(), 2);
        for ev in events.iter() {
            assert!(
                ev.contains("IoError") && ev.contains("write_bytes_so_far: Some(0)"),
                "unexpected event: {ev:?}"
            );
        }
        drop(events);

        // RawUpgraded<LocalMode> enforces the same bounds and short-circuits empty writes.
        let mut raw = upgraded.into_inner();
        assert!(matches!(raw.poll_write(&mut cx, &[]), Poll::Ready(Ok(0))));
        assert!(matches!(
            raw.poll_write_vectored(&mut cx, &[io::IoSlice::new(&[])]),
            Poll::Ready(Ok(0))
        ));
        let Poll::Ready(Err(err)) = raw.poll_write(&mut cx, b"abcd") else {
            panic!("expected {expected:?} for RawUpgraded::poll_write({bad})");
        };
        assert_eq!(err.kind(), expected);
        let Poll::Ready(Err(err)) = raw.poll_write_vectored(&mut cx, &slices) else {
            panic!("expected {expected:?} for RawUpgraded::poll_write_vectored({bad})");
        };
        assert_eq!(err.kind(), expected);
    }
}
