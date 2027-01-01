//! Type-erased `hyper::rt::{Read, Write}` stream wrappers for `SendMode` and
//! `LocalMode` connection pipelines.

#![forbid(unsafe_code)]

use std::any::{Any, TypeId};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::rt::{Read, ReadBufCursor, Write};

use crate::observer::transport::TransportObservation;

trait LocalIo: Read + Write + Unpin + 'static {}
impl<T> LocalIo for T where T: Read + Write + Unpin + 'static {}

trait SendIo: LocalIo + Send {}
impl<T> SendIo for T where T: Read + Write + Send + Unpin + 'static {}

#[cold]
#[inline(never)]
fn unreachable_empty_slot() -> ! {
    unreachable!("TypeId matched before downcast_mut")
}

macro_rules! define_dyn_io {
    (
        $(#[$meta:meta])*
        $name:ident,
        $trait_name:ident,
        [ $($extra_bounds:tt)* ]
        $(, upcast_from: $other:ident)?
    ) => {
        $(#[$meta])*
        pub(crate) struct $name {
            // Field drop order is significant: drop the underlying I/O stream
            // before releasing any attached lifecycle observation.
            io: Box<dyn $trait_name>,
            _observation: Option<TransportObservation>,
        }

        impl $name {
            /// Erase `stream` behind a single heap allocation, or return it unchanged
            /// without double-boxing when `T` is already `Self` (or an upcastable
            /// erased stream).
            #[inline]
            pub(crate) fn new<T>(stream: T) -> Self
            where
                T: Read + Write + $($extra_bounds)* Unpin + 'static,
            {
                if TypeId::of::<T>() == TypeId::of::<Self>() {
                    let mut slot = Some(stream);
                    if let Some(existing) = (&mut slot as &mut dyn Any)
                        .downcast_mut::<Option<Self>>()
                        .and_then(Option::take)
                    {
                        return existing;
                    }
                    unreachable_empty_slot();
                }
                $(
                    if TypeId::of::<T>() == TypeId::of::<$other>() {
                        let mut slot = Some(stream);
                        if let Some(existing) = (&mut slot as &mut dyn Any)
                            .downcast_mut::<Option<$other>>()
                            .and_then(Option::take)
                        {
                            return Self {
                                io: existing.io,
                                _observation: existing._observation,
                            };
                        }
                        unreachable_empty_slot();
                    }
                )?
                Self {
                    io: Box::new(stream),
                    _observation: None,
                }
            }

            /// Attach a physical HTTP/1 transport observation handle dropped
            /// strictly after the underlying I/O stream without adding another
            /// wrapper allocation or virtual-dispatch hop.
            #[inline]
            pub(super) fn attach_observation(&mut self, observation: TransportObservation) {
                debug_assert!(
                    self._observation.is_none(),
                    "DynIo transport observation must be attached at most once"
                );
                self._observation = Some(observation);
            }

            #[cfg(test)]
            fn inner_data_ptr(&self) -> *const () {
                std::ptr::from_ref::<dyn $trait_name>(&*self.io).cast::<()>()
            }
        }

        impl Read for $name {
            #[inline]
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut *self.io).poll_read(cx, buf)
            }
        }

        impl Write for $name {
            #[inline]
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut *self.io).poll_write(cx, buf)
            }

            #[inline]
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut *self.io).poll_flush(cx)
            }

            #[inline]
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut *self.io).poll_shutdown(cx)
            }

            #[inline]
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut *self.io).poll_write_vectored(cx, bufs)
            }

            #[inline]
            fn is_write_vectored(&self) -> bool {
                self.io.is_write_vectored()
            }
        }
    };
}

define_dyn_io!(
    /// Type-erased `Send` stream for HTTP/1, HTTP/2, TLS, and proxy pipelines.
    DynIoSend,
    SendIo,
    [Send+]
);

define_dyn_io!(
    /// Type-erased `!Send` stream for `LocalMode` HTTP/1, HTTP/2, TLS, and proxy pipelines.
    DynIoLocal,
    LocalIo,
    [],
    upcast_from: DynIoSend
);

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::io::IoSlice;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    use hyper::rt::ReadBuf;

    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
        NoopRequestObservation, Observer, RequestInfo,
    };

    use super::*;

    struct RecordingSendIo {
        read_chunks: VecDeque<Poll<io::Result<Vec<u8>>>>,
        write_results: VecDeque<Poll<io::Result<usize>>>,
        written: Arc<Mutex<Vec<u8>>>,
        vectored_calls: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
        shutdowns: Arc<AtomicUsize>,
        vectored: bool,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    struct SendIoHandles {
        written: Arc<Mutex<Vec<u8>>>,
        vectored_calls: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
        shutdowns: Arc<AtomicUsize>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl RecordingSendIo {
        fn new(vectored: bool) -> (Self, SendIoHandles) {
            let written = Arc::new(Mutex::new(Vec::new()));
            let vectored_calls = Arc::new(AtomicUsize::new(0));
            let flushes = Arc::new(AtomicUsize::new(0));
            let shutdowns = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    read_chunks: VecDeque::from([
                        Poll::Pending,
                        Poll::Ready(Ok(b"pong".to_vec())),
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "eof"))),
                    ]),
                    write_results: VecDeque::from([Poll::Pending]),
                    written: Arc::clone(&written),
                    vectored_calls: Arc::clone(&vectored_calls),
                    flushes: Arc::clone(&flushes),
                    shutdowns: Arc::clone(&shutdowns),
                    vectored,
                    events: Arc::clone(&events),
                },
                SendIoHandles {
                    written,
                    vectored_calls,
                    flushes,
                    shutdowns,
                    events,
                },
            )
        }
    }

    impl Drop for RecordingSendIo {
        fn drop(&mut self) {
            self.events.lock().unwrap().push("io-dropped");
        }
    }

    impl Read for RecordingSendIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            match self.read_chunks.pop_front() {
                Some(Poll::Pending) => Poll::Pending,
                Some(Poll::Ready(Ok(bytes))) => {
                    buf.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                Some(Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl Write for RecordingSendIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(res) = self.write_results.pop_front() {
                return res;
            }
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls.fetch_add(1, Ordering::Relaxed);
            let mut written = self.written.lock().unwrap();
            let mut total = 0;
            for slice in bufs {
                written.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
    }

    struct RecordingLocalIo {
        vectored_calls: Rc<Cell<usize>>,
        flushes: Rc<Cell<usize>>,
        shutdowns: Rc<Cell<usize>>,
        written: Rc<Mutex<Vec<u8>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
        vectored: bool,
    }

    impl Drop for RecordingLocalIo {
        fn drop(&mut self) {
            self.events.lock().unwrap().push("io-dropped");
        }
    }

    impl Read for RecordingLocalIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            buf.put_slice(b"ok");
            Poll::Ready(Ok(()))
        }
    }

    impl Write for RecordingLocalIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.set(self.flushes.get() + 1);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns.set(self.shutdowns.get() + 1);
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls.set(self.vectored_calls.get() + 1);
            let mut total = 0;
            let mut written = self.written.lock().unwrap();
            for slice in bufs {
                written.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
    }

    struct OrderObserver {
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Observer for OrderObserver {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = Self;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (
                Interest::CONNECTION_LIFECYCLE,
                Self {
                    events: Arc::clone(&self.events),
                },
            )
        }
    }

    impl ConnectionObservation for OrderObserver {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            if matches!(event, ConnectionObservationEvent::Closed { .. }) {
                self.events.lock().unwrap().push("obs-closed");
            }
        }
    }

    fn make_transport(events: &Arc<Mutex<Vec<&'static str>>>) -> TransportObservation {
        let observer = OrderObserver {
            events: Arc::clone(events),
        };
        let (interest, _) = observer.begin(
            RequestInfo {
                method: &http::Method::GET,
                initial_uri: &http::Uri::from_static("http://example.test/"),
            },
            None,
        );
        assert_eq!(interest, Interest::EMPTY);
        let owner = ConnectionObservationOwner::new(&observer).unwrap();
        let transport = TransportObservation::new(&owner).unwrap();
        transport.established();
        transport
    }

    #[test]
    fn dyn_io_send_forwards_all_io_ops_avoids_double_boxing_and_drops_io_before_observation() {
        fn assert_send<T: Send + Unpin + 'static>(_: &T) {}

        let (io, h) = RecordingSendIo::new(true);
        let first = DynIoSend::new(io);
        assert_send(&first);
        let ptr_before = first.inner_data_ptr();
        let mut second = DynIoSend::new(first);
        assert_eq!(
            second.inner_data_ptr(),
            ptr_before,
            "wrapping an existing DynIoSend must not double-box"
        );
        assert!(second.is_write_vectored());

        let mut cx = Context::from_waker(Waker::noop());
        let mut raw = [0u8; 8];
        let mut rbuf = ReadBuf::new(&mut raw);
        assert!(
            Pin::new(&mut second)
                .poll_read(&mut cx, rbuf.unfilled())
                .is_pending()
        );
        assert!(matches!(
            Pin::new(&mut second).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"pong");
        assert!(matches!(
            Pin::new(&mut second).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(
            Pin::new(&mut second).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"pong");

        assert!(
            Pin::new(&mut second)
                .poll_write(&mut cx, b"ignored")
                .is_pending()
        );
        assert!(matches!(
            Pin::new(&mut second).poll_write(&mut cx, b"hi "),
            Poll::Ready(Ok(3))
        ));
        let bufs = [IoSlice::new(b"hello "), IoSlice::new(b"world")];
        assert!(matches!(
            Pin::new(&mut second).poll_write_vectored(&mut cx, &bufs),
            Poll::Ready(Ok(11))
        ));
        assert!(matches!(
            Pin::new(&mut second).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut second).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(h.vectored_calls.load(Ordering::Relaxed), 1);
        assert_eq!(h.flushes.load(Ordering::Relaxed), 1);
        assert_eq!(h.shutdowns.load(Ordering::Relaxed), 1);
        assert_eq!(h.written.lock().unwrap().as_slice(), b"hi hello world");

        // Verify drop order and observation preservation across identity re-wrap.
        let transport = make_transport(&h.events);
        second.attach_observation(transport.clone());
        transport.driver_ended(None);
        drop(transport);
        let third = DynIoSend::new(second);
        assert_eq!(third.inner_data_ptr(), ptr_before);
        assert!(h.events.lock().unwrap().is_empty());
        drop(third);
        assert_eq!(*h.events.lock().unwrap(), vec!["io-dropped", "obs-closed"]);

        // Verify `is_write_vectored() == false` also forwards accurately.
        let (non_vec, _) = RecordingSendIo::new(false);
        assert!(!DynIoSend::new(non_vec).is_write_vectored());
    }

    #[test]
    fn dyn_io_local_forwards_all_io_ops_avoids_double_boxing_and_upcasts_from_send() {
        let calls = Rc::new(Cell::new(0));
        let flushes = Rc::new(Cell::new(0));
        let shutdowns = Rc::new(Cell::new(0));
        let written = Rc::new(Mutex::new(Vec::new()));
        let local_events = Arc::new(Mutex::new(Vec::new()));
        let first = DynIoLocal::new(RecordingLocalIo {
            vectored_calls: Rc::clone(&calls),
            flushes: Rc::clone(&flushes),
            shutdowns: Rc::clone(&shutdowns),
            written: Rc::clone(&written),
            events: Arc::clone(&local_events),
            vectored: true,
        });
        let ptr_before = first.inner_data_ptr();
        let mut second = DynIoLocal::new(first);
        assert_eq!(
            second.inner_data_ptr(),
            ptr_before,
            "wrapping an existing DynIoLocal must not double-box"
        );
        assert!(second.is_write_vectored());

        let mut cx = Context::from_waker(Waker::noop());
        let mut raw = [0u8; 4];
        let mut rbuf = ReadBuf::new(&mut raw);
        assert!(matches!(
            Pin::new(&mut second).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"ok");
        assert!(matches!(
            Pin::new(&mut second).poll_write(&mut cx, b"!"),
            Poll::Ready(Ok(1))
        ));
        let bufs = [IoSlice::new(b"ab"), IoSlice::new(b"cde")];
        assert!(matches!(
            Pin::new(&mut second).poll_write_vectored(&mut cx, &bufs),
            Poll::Ready(Ok(5))
        ));
        assert!(matches!(
            Pin::new(&mut second).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut second).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(calls.get(), 1);
        assert_eq!(flushes.get(), 1);
        assert_eq!(shutdowns.get(), 1);
        assert_eq!(written.lock().unwrap().as_slice(), b"!abcde");

        let local_transport = make_transport(&local_events);
        second.attach_observation(local_transport.clone());
        local_transport.driver_ended(None);
        drop(local_transport);
        let third = DynIoLocal::new(second);
        assert_eq!(third.inner_data_ptr(), ptr_before);
        drop(third);
        assert_eq!(
            *local_events.lock().unwrap(),
            vec!["io-dropped", "obs-closed"]
        );

        // Upcasting DynIoSend -> DynIoLocal preserves pointer identity and attached observation.
        let (send_io, send_h) = RecordingSendIo::new(false);
        let mut send_dyn = DynIoSend::new(send_io);
        let send_ptr = send_dyn.inner_data_ptr();
        let transport = make_transport(&send_h.events);
        send_dyn.attach_observation(transport.clone());
        transport.driver_ended(None);
        drop(transport);
        let local_dyn = DynIoLocal::new(send_dyn);
        assert_eq!(
            local_dyn.inner_data_ptr(),
            send_ptr,
            "upcasting DynIoSend into DynIoLocal must not double-box"
        );
        assert!(!local_dyn.is_write_vectored());
        drop(local_dyn);
        assert_eq!(
            *send_h.events.lock().unwrap(),
            vec!["io-dropped", "obs-closed"]
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "at most once")]
    fn dyn_io_send_rejects_duplicate_attach_observation() {
        let (io, h) = RecordingSendIo::new(false);
        let mut dyn_io = DynIoSend::new(io);
        let t1 = make_transport(&h.events);
        let t2 = make_transport(&h.events);
        dyn_io.attach_observation(t1);
        dyn_io.attach_observation(t2);
    }
}
