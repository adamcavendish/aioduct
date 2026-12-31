#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, mpsc};
use std::task::Wake;

use super::*;

mod benchmark;

struct TestBody {
    poll: Box<dyn FnMut() -> FrameResult + Send>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> FrameResult {
        (self.poll)()
    }
}

impl Drop for TestBody {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

fn body(poll: impl FnMut() -> FrameResult + Send + 'static) -> (TestBody, Arc<AtomicBool>) {
    let dropped = Arc::new(AtomicBool::new(false));
    let flag = dropped.clone();
    (
        TestBody {
            poll: Box::new(poll),
            on_drop: Some(Box::new(move || flag.store(true, Ordering::SeqCst))),
        },
        dropped,
    )
}

fn poll<B: Body<Data = Bytes, Error = AioductError> + Unpin>(body: &mut B) -> FrameResult {
    Pin::new(body).poll_frame(&mut Context::from_waker(Waker::noop()))
}

fn active(owners: &ResponseOwners) -> usize {
    owners.0.lock().unwrap().owners.len()
}

fn cause() -> Cause {
    super::super::lifecycle::driver_lost()
}

fn assert_closed(body: &mut ResponseBody<TestBody>) {
    let Poll::Ready(Some(Err(error))) = poll(body) else {
        panic!("missing close error")
    };
    assert!(error.to_string().contains("driver stopped"), "{error}");
    assert!(matches!(poll(body), Poll::Ready(None)));
}

#[test]
fn close_disposes_never_polled_body_while_wrapper_survives() {
    let owners = ResponseOwners::default();
    let (body, dropped) = body(|| Poll::Pending);
    let mut body = owners.register(body);
    owners.close(cause());
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
    assert_closed(&mut body);
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn close_wakes_pending_reader_and_late_registration_observes_outcome() {
    let owners = ResponseOwners::default();
    let (test, dropped) = body(|| Poll::Pending);
    let mut body = owners.register(test);
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    assert!(
        Pin::new(&mut body)
            .poll_frame(&mut Context::from_waker(&waker))
            .is_pending()
    );
    owners.close(cause());
    assert_eq!(wake.0.load(Ordering::SeqCst), 1);
    assert!(dropped.load(Ordering::SeqCst));
    assert_closed(&mut body);
    let (test, dropped) = self::body(|| Poll::Pending);
    let mut late = owners.register(test);
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
    assert_closed(&mut late);
}

#[test]
fn close_preserves_all_buffered_frames_and_complete_eof() {
    let owners = ResponseOwners::default();
    let mut frames = VecDeque::from([Bytes::from_static(b"one"), Bytes::from_static(b"two")]);
    let (test, dropped) =
        body(move || Poll::Ready(frames.pop_front().map(|data| Ok(Frame::data(data)))));
    let mut body = owners.register(test);
    owners.close(cause());
    assert!(dropped.load(Ordering::SeqCst));
    for expected in ["one", "two"] {
        let Poll::Ready(Some(Ok(frame))) = poll(&mut body) else {
            panic!("lost frame")
        };
        assert_eq!(frame.into_data().unwrap(), expected);
    }
    assert!(matches!(poll(&mut body), Poll::Ready(None)));
    assert_eq!(active(&owners), 0);
}

#[test]
fn eof_and_error_destroy_owner_before_retained_wrapper_is_dropped() {
    for error in [false, true] {
        let owners = ResponseOwners::default();
        let (test, dropped) =
            body(move || Poll::Ready(error.then(|| Err(AioductError::Unsupported("test".into())))));
        let mut body = owners.register(test);
        assert!(poll(&mut body).is_ready());
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(active(&owners), 0);
        owners.close(cause());
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
    }
}

#[test]
fn disposal_stays_registered_until_destructor_returns_and_runs_outside_locks() {
    let owners = ResponseOwners::default();
    let in_drop = Arc::new(Barrier::new(2));
    let (release, wait) = mpsc::channel();
    let (mut test, dropped) = body(|| Poll::Ready(None));
    let barrier = in_drop.clone();
    let registry = owners.clone();
    let flag = dropped.clone();
    test.on_drop = Some(Box::new(move || {
        assert_eq!(active(&registry), 1);
        barrier.wait();
        wait.recv().unwrap();
        flag.store(true, Ordering::SeqCst);
    }));
    let mut body = owners.register(test);
    let record = body.0.clone();
    let reader = std::thread::spawn(move || {
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
        body
    });
    in_drop.wait();
    assert!(record.0.try_lock().is_ok());
    owners.close(cause());
    owners.close(cause());
    assert_eq!(active(&owners), 1);
    assert!(!dropped.load(Ordering::SeqCst));
    release.send(()).unwrap();
    let _retained = reader.join().unwrap();
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
}

#[test]
fn close_during_poll_preserves_frame_then_snapshots_and_drops_once() {
    let owners = ResponseOwners::default();
    let polling = Arc::new(Barrier::new(2));
    let (release, wait) = mpsc::channel();
    let barrier = polling.clone();
    let mut first = true;
    let (test, dropped) = body(move || {
        if first {
            first = false;
            barrier.wait();
            wait.recv().unwrap();
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"kept")))))
        } else {
            Poll::Pending
        }
    });
    let mut body = owners.register(test);
    let reader = std::thread::spawn(move || {
        let result = poll(&mut body);
        (result, body)
    });
    polling.wait();
    owners.close(cause());
    assert_eq!(active(&owners), 1);
    assert!(!dropped.load(Ordering::SeqCst));
    release.send(()).unwrap();
    let (Poll::Ready(Some(Ok(frame))), mut body) = reader.join().unwrap() else {
        panic!("lost active frame")
    };
    assert_eq!(frame.into_data().unwrap(), "kept");
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
    assert_closed(&mut body);
}

#[test]
fn concurrent_terminal_error_keeps_original_cause() {
    let owners = ResponseOwners::default();
    let registry = owners.clone();
    let (test, _) = body(move || {
        registry.close(cause());
        Poll::Ready(Some(Err(closed_error(HttpProtocolError::QuicClosed {
            kind: crate::QuicCloseKind::LocallyClosed,
            message: "closed".to_owned(),
        }))))
    });
    let mut body = owners.register(test);
    assert_closed(&mut body);
    assert_eq!(active(&owners), 0);
}

#[test]
fn dropping_wrapper_during_snapshot_does_not_acknowledge_early() {
    let owners = ResponseOwners::default();
    let polling = Arc::new(Barrier::new(2));
    let (release, wait) = mpsc::channel();
    let barrier = polling.clone();
    let (test, dropped) = body(move || {
        barrier.wait();
        wait.recv().unwrap();
        Poll::Pending
    });
    let body = owners.register(test);
    let closing = owners.clone();
    let closer = std::thread::spawn(move || closing.close(cause()));
    polling.wait();
    drop(body);
    assert_eq!(active(&owners), 1);
    assert!(!dropped.load(Ordering::SeqCst));
    release.send(()).unwrap();
    closer.join().unwrap();
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
}

#[test]
fn unwinding_poll_or_snapshot_disposes_owner_and_leaves_a_terminal_receipt() {
    for snapshot in [false, true] {
        let owners = ResponseOwners::default();
        let (test, dropped) = body(|| panic!("injected body poll panic"));
        let mut body = owners.register(test);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if snapshot {
                owners.close(cause());
            } else {
                let _ = poll(&mut body);
            }
        }));
        assert!(outcome.is_err());
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(active(&owners), 0);
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Err(_)))));
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
    }
}

#[test]
fn close_wakes_and_destroys_reentrant_wakers_outside_both_locks() {
    struct ReentrantWake {
        owners: ResponseOwners,
        record: Weak<Record<TestBody>>,
        dropped: Arc<AtomicBool>,
    }
    impl Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            assert!(self.owners.0.try_lock().is_ok());
            assert!(self.record.upgrade().unwrap().0.try_lock().is_ok());
            self.owners.close(cause());
        }
    }
    impl Drop for ReentrantWake {
        fn drop(&mut self) {
            assert!(self.owners.0.try_lock().is_ok());
            assert!(self.record.upgrade().unwrap().0.try_lock().is_ok());
            self.dropped.store(true, Ordering::SeqCst);
        }
    }
    let owners = ResponseOwners::default();
    let (test, _) = body(|| Poll::Pending);
    let mut body = owners.register(test);
    let dropped = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(ReentrantWake {
        owners: owners.clone(),
        record: Arc::downgrade(&body.0),
        dropped: dropped.clone(),
    }));
    assert!(
        Pin::new(&mut body)
            .poll_frame(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    owners.close(cause());
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(active(&owners), 0);
}

#[test]
fn late_handoff_stays_registered_through_destruction() {
    let owners = ResponseOwners::default();
    owners.close(cause());
    let (entered, in_drop) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let (mut test, _) = body(|| Poll::Pending);
    test.on_drop = Some(Box::new(move || {
        entered.send(()).unwrap();
        wait.recv().unwrap();
    }));
    let registry = owners.clone();
    let register = std::thread::spawn(move || registry.register(test));
    in_drop
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(active(&owners), 1);
    owners.close(cause());
    assert_eq!(active(&owners), 1);
    release.send(()).unwrap();
    let mut retained = register.join().unwrap();
    assert_eq!(active(&owners), 0);
    assert_closed(&mut retained);
}

#[test]
fn snapshot_preserves_goaway_and_local_protocol_errors_over_graceful_driver_close() {
    let graceful = crate::HttpProtocolError::Http3Connection {
        origin: crate::PeerOrigin::Remote,
        code: Some(crate::HttpProtocolError::H3_NO_ERROR),
        message: "graceful peer close".to_owned(),
    };

    // Local H3_FRAME_ERROR emitted during snapshot must not be downgraded to H3_NO_ERROR.
    let owners = ResponseOwners::default();
    let local_frame_err = crate::AioductError::HttpProtocol(
        crate::h3_proto::error::H3ConnectionClose::frame_error("truncated DATA")
            .into_protocol_error(),
    );
    let (test, _) = body(move || Poll::Ready(Some(Err(local_frame_err.clone()))));
    let mut retained = owners.register(test);
    owners.close(graceful.clone());
    let err = match poll(&mut retained) {
        Poll::Ready(Some(Err(err))) => err,
        other => panic!("expected preserved frame error, got {other:?}"),
    };
    assert_eq!(
        err.http_protocol()
            .and_then(crate::HttpProtocolError::h3_error_code),
        Some(crate::HttpProtocolError::H3_FRAME_ERROR)
    );

    // Http3GoAway emitted during snapshot must not be downgraded to H3_NO_ERROR.
    let owners2 = ResponseOwners::default();
    let goaway_err =
        crate::AioductError::HttpProtocol(crate::h3_transport::error::map_h3_remote_closing(8));
    let (test2, _) = body(move || Poll::Ready(Some(Err(goaway_err.clone()))));
    let mut retained2 = owners2.register(test2);
    owners2.close(graceful);
    let err2 = match poll(&mut retained2) {
        Poll::Ready(Some(Err(err))) => err,
        other => panic!("expected preserved GOAWAY error, got {other:?}"),
    };
    assert_eq!(
        err2.http_protocol()
            .and_then(crate::HttpProtocolError::h3_last_stream_id),
        Some(8)
    );
}

#[test]
fn response_body_size_hint_and_is_end_stream_track_live_and_snapshot_state() {
    struct HintedBody {
        chunks: VecDeque<Bytes>,
        remaining: u64,
        ended: bool,
    }

    impl Body for HintedBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> FrameResult {
            match self.chunks.pop_front() {
                Some(chunk) => {
                    self.remaining = self.remaining.saturating_sub(chunk.len() as u64);
                    Poll::Ready(Some(Ok(Frame::data(chunk))))
                }
                None => {
                    self.ended = true;
                    Poll::Ready(None)
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.ended
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.remaining)
        }
    }

    // Live body delegates size_hint and is_end_stream; snapshot preserves exact
    // buffered byte hint and reaches is_end_stream once drained.
    let owners = ResponseOwners::default();
    let inner = HintedBody {
        chunks: VecDeque::from([Bytes::from_static(b"hello"), Bytes::from_static(b" world")]),
        remaining: 11,
        ended: false,
    };
    let mut wrapped = owners.register(inner);
    assert!(!wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().exact(), Some(11));

    let Poll::Ready(Some(Ok(first))) = poll(&mut wrapped) else {
        panic!("expected first chunk");
    };
    assert_eq!(first.into_data().unwrap(), "hello");
    assert!(!wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().exact(), Some(6));

    owners.close(cause());
    assert!(!wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().exact(), Some(6));
    let Poll::Ready(Some(Ok(second))) = poll(&mut wrapped) else {
        panic!("expected snapshotted second chunk");
    };
    assert_eq!(second.into_data().unwrap(), " world");
    assert!(wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().exact(), Some(0));
    assert!(matches!(poll(&mut wrapped), Poll::Ready(None)));
}

#[test]
fn snapshot_bounds_buffered_frames_and_bytes_on_teardown() {
    // Frame cap: stops at MAX_SNAPSHOT_FRAMES and surfaces terminal close error.
    let owners = ResponseOwners::default();
    let emitted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&emitted);
    let (test, dropped) = body(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
    });
    let mut wrapped = owners.register(test);
    owners.close(cause());
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(emitted.load(Ordering::SeqCst), MAX_SNAPSHOT_FRAMES + 1);
    assert!(!wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().lower(), MAX_SNAPSHOT_FRAMES as u64);
    assert_eq!(wrapped.size_hint().upper(), None);
    for _ in 0..MAX_SNAPSHOT_FRAMES {
        let Poll::Ready(Some(Ok(frame))) = poll(&mut wrapped) else {
            panic!("expected buffered frame within snapshot cap");
        };
        assert_eq!(frame.into_data().unwrap().as_ref(), b"x");
    }
    assert_closed(&mut wrapped);

    // Byte cap: stops once buffering the next frame would exceed MAX_SNAPSHOT_BYTES.
    let owners2 = ResponseOwners::default();
    let chunk = Bytes::from(vec![0x55u8; 1024 * 1024]);
    let emitted2 = Arc::new(AtomicUsize::new(0));
    let counter2 = Arc::clone(&emitted2);
    let chunk_clone = chunk.clone();
    let (test2, dropped2) = body(move || {
        counter2.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(chunk_clone.clone()))))
    });
    let mut wrapped2 = owners2.register(test2);
    owners2.close(cause());
    assert!(dropped2.load(Ordering::SeqCst));
    let expected_chunks = MAX_SNAPSHOT_BYTES / chunk.len();
    assert_eq!(emitted2.load(Ordering::SeqCst), expected_chunks + 1);
    for _ in 0..expected_chunks {
        let Poll::Ready(Some(Ok(frame))) = poll(&mut wrapped2) else {
            panic!("expected buffered chunk within snapshot byte cap");
        };
        assert_eq!(frame.into_data().unwrap().len(), chunk.len());
    }
    assert_closed(&mut wrapped2);

    // Complete response at exact MAX_SNAPSHOT_BYTES succeeds cleanly without false close error.
    let owners3 = ResponseOwners::default();
    let remaining = Arc::new(AtomicUsize::new(expected_chunks));
    let remaining_clone = Arc::clone(&remaining);
    let (test3, dropped3) = body(move || {
        if remaining_clone.fetch_sub(1, Ordering::SeqCst) > 0 {
            Poll::Ready(Some(Ok(Frame::data(chunk.clone()))))
        } else {
            Poll::Ready(None)
        }
    });
    let mut wrapped3 = owners3.register(test3);
    owners3.close(cause());
    assert!(dropped3.load(Ordering::SeqCst));
    assert_eq!(
        wrapped3.size_hint().exact(),
        Some(MAX_SNAPSHOT_BYTES as u64)
    );
    for _ in 0..expected_chunks {
        let Poll::Ready(Some(Ok(frame))) = poll(&mut wrapped3) else {
            panic!("expected exact-limit buffered chunk");
        };
        assert_eq!(frame.into_data().unwrap().len(), 1024 * 1024);
    }
    assert!(wrapped3.is_end_stream());
    assert!(matches!(poll(&mut wrapped3), Poll::Ready(None)));
}

#[test]
fn close_preserves_buffered_data_and_trailers_and_bounds_trailer_snapshot_bytes() {
    let owners = ResponseOwners::default();
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-checksum",
        http::HeaderValue::from_static("sha256:snapshotted"),
    );
    let mut frames = VecDeque::from([
        Frame::data(Bytes::from_static(b"hello")),
        Frame::trailers(trailers),
    ]);
    let (test, dropped) = body(move || Poll::Ready(frames.pop_front().map(Ok)));
    let mut wrapped = owners.register(test);
    owners.close(cause());
    assert!(dropped.load(Ordering::SeqCst));
    assert!(!wrapped.is_end_stream());
    // size_hint reflects DATA bytes only, excluding trailer metadata.
    assert_eq!(wrapped.size_hint().exact(), Some(5));

    let Poll::Ready(Some(Ok(data_frame))) = poll(&mut wrapped) else {
        panic!("expected snapshotted DATA frame");
    };
    assert_eq!(data_frame.into_data().unwrap().as_ref(), b"hello");
    assert!(!wrapped.is_end_stream());
    assert_eq!(wrapped.size_hint().exact(), Some(0));

    let Poll::Ready(Some(Ok(trailer_frame))) = poll(&mut wrapped) else {
        panic!("expected snapshotted Trailers frame");
    };
    let received_trailers = trailer_frame.into_trailers().unwrap();
    assert_eq!(received_trailers["x-checksum"], "sha256:snapshotted");
    assert!(wrapped.is_end_stream());
    assert!(matches!(poll(&mut wrapped), Poll::Ready(None)));

    // Oversized trailer snapshot respects MAX_SNAPSHOT_BYTES.
    let owners_big = ResponseOwners::default();
    let mut oversized_trailers = http::HeaderMap::new();
    let chunk_val = http::HeaderValue::from_bytes(&vec![b'a'; 64 * 1024]).unwrap();
    for _ in 0..((MAX_SNAPSHOT_BYTES / (64 * 1024)) + 1) {
        oversized_trailers.append("x-big", chunk_val.clone());
    }
    let mut big_frames = VecDeque::from([Frame::trailers(oversized_trailers)]);
    let (test_big, dropped_big) = body(move || Poll::Ready(big_frames.pop_front().map(Ok)));
    let mut wrapped_big = owners_big.register(test_big);
    owners_big.close(cause());
    assert!(dropped_big.load(Ordering::SeqCst));
    assert_closed(&mut wrapped_big);
}
