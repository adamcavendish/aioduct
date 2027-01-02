use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::Mutex;

use futures_util::task::AtomicWaker;

use super::*;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::PeerOrigin;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::quic::QuicEndpoint;
use crate::quic::driver_state::DriverTermination;
use crate::quic::{H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};
use crate::{HttpProtocolError, QuicDriverErrorKind};

mod candidates;
use candidates::{SocketEvent, SocketRelease};

#[derive(Debug, Default)]
struct Fault {
    failed: AtomicBool,
    writes: Mutex<WriteGate>,
    waker: AtomicWaker,
    poller_owner: Mutex<std::sync::Weak<()>>,
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
enum WriteGate {
    #[default]
    Open,
    Paused,
    Parked,
    #[cfg(any(feature = "tokio", feature = "smol"))]
    PassOne,
}

impl Fault {
    fn trigger(&self) {
        self.failed.store(true, Ordering::SeqCst);
        self.waker.wake();
    }

    fn check(&self, cx: &Context<'_>) -> io::Result<()> {
        self.waker.register(cx.waker());
        if self.failed.load(Ordering::SeqCst) {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, SocketFault))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("injected H3 transport socket failure")]
struct SocketFault;

#[derive(Debug)]
struct FaultSocket {
    inner: Arc<dyn H3UdpSocket>,
    receive: Arc<Fault>,
    writes: Arc<Mutex<Vec<Arc<Fault>>>>,
    // Observe the real runtime socket after this wrapper drops its owner.
    _release: SocketRelease,
}

#[derive(Debug)]
struct FaultSender {
    inner: Pin<Box<dyn H3UdpSender>>,
    fault: Arc<Fault>,
    // Last field: Weak expiry observes destruction of the actual sender.
    _owner: Arc<()>,
}

impl H3UdpSender for FaultSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        self.fault.check(cx)?;
        {
            let mut gate = self.fault.writes.lock().unwrap();
            match *gate {
                WriteGate::Open => {}
                WriteGate::Paused | WriteGate::Parked => {
                    *gate = WriteGate::Parked;
                    return Poll::Pending;
                }
                #[cfg(any(feature = "tokio", feature = "smol"))]
                WriteGate::PassOne => *gate = WriteGate::Paused,
            }
        }
        self.inner.as_mut().poll_send(cx, transmit)
    }
}

impl H3UdpSocket for FaultSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        let fault = Arc::new(Fault::default());
        let owner = Arc::new(());
        *fault.poller_owner.lock().unwrap() = Arc::downgrade(&owner);
        self.writes.lock().unwrap().push(fault.clone());
        Box::pin(FaultSender {
            inner: self.inner.clone().create_sender(),
            fault,
            _owner: owner,
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.receive.check(cx)?;
        self.inner.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[derive(Debug)]
struct ControlledRuntime {
    inner: Arc<dyn QuicRuntime>,
    tasks: Mutex<Vec<Option<oneshot::Sender<()>>>>,
    receive: Arc<Fault>,
    writes: Arc<Mutex<Vec<Arc<Fault>>>>,
    discard: usize,
    sockets: Arc<Mutex<Vec<SocketEvent>>>,
}

impl ControlledRuntime {
    fn new(inner: Arc<dyn QuicRuntime>, discard: usize) -> Arc<Self> {
        Arc::new(Self {
            inner,
            tasks: Mutex::default(),
            receive: Arc::default(),
            writes: Arc::default(),
            discard,
            sockets: Arc::default(),
        })
    }

    fn cancel(&self, index: usize) {
        self.tasks.lock().unwrap()[index]
            .take()
            .unwrap()
            .send(())
            .unwrap();
    }
}

impl QuicRuntime for ControlledRuntime {
    fn sleep_until(&self, deadline: crate::core::time::MonoTime) -> crate::quic::BoxUnitFuture {
        self.inner.sleep_until(deadline)
    }
    fn now(&self) -> crate::core::time::MonoTime {
        self.inner.now()
    }
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
        let addr = socket.local_addr()?;
        let inner: Arc<dyn H3UdpSocket> = Arc::from(self.inner.wrap_udp_socket(socket)?);
        let release = SocketRelease::new(addr, &inner, self.sockets.clone());
        Ok(Box::new(FaultSocket {
            inner,
            receive: self.receive.clone(),
            writes: self.writes.clone(),
            _release: release,
        }))
    }
    fn spawn(&self, mut future: crate::quic::BoxUnitFuture) {
        let (cancel, mut cancelled) = oneshot::channel();
        let index = {
            let mut tasks = self.tasks.lock().unwrap();
            let index = tasks.len();
            tasks.push(Some(cancel));
            index
        };
        if index == self.discard {
            drop(future);
            return;
        }
        self.inner.spawn(Box::pin(async move {
            futures_util::future::poll_fn(|cx| {
                if Pin::new(&mut cancelled).poll(cx).is_ready() {
                    Poll::Ready(())
                } else {
                    future.as_mut().poll(cx)
                }
            })
            .await;
            drop(future);
        }));
    }
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    ConnectionDrop,
    WriteIo,
    EndpointDrop,
    ReadIo,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
const FAILURES: [Failure; 4] = [
    Failure::ConnectionDrop,
    Failure::WriteIo,
    Failure::EndpointDrop,
    Failure::ReadIo,
];

impl Failure {
    fn trigger(self, runtime: &ControlledRuntime, connection: &ObservedConnection) {
        if matches!(self, Self::WriteIo) {
            // Queue a transmission before publishing the fault. A parallel
            // executor may otherwise close the connection before send_datagram.
            *runtime.writes.lock().unwrap()[0].writes.lock().unwrap() = WriteGate::Paused;
            connection
                .send_datagram(Bytes::from_static(b"trigger"))
                .unwrap();
        }
        match self {
            // The shared endpoint is task 0, the outbound client task 1.
            Self::ConnectionDrop => runtime.cancel(1),
            Self::WriteIo => runtime.writes.lock().unwrap()[0].trigger(),
            Self::EndpointDrop => runtime.cancel(0),
            Self::ReadIo => runtime.receive.trigger(),
        }
    }

    fn check(self, error: &crate::AioductError) {
        let protocol = error
            .http_protocol()
            .unwrap_or_else(|| panic!("expected HttpProtocolError for {self:?}, got {error:?}"));
        self.check_protocol(protocol);
    }

    fn check_protocol(self, protocol: &HttpProtocolError) {
        match (self, protocol) {
            (
                Self::ConnectionDrop,
                HttpProtocolError::QuicDriver {
                    kind: QuicDriverErrorKind::Stopped,
                    endpoint_lost: false,
                    ..
                },
            ) => {}
            (
                Self::WriteIo,
                HttpProtocolError::QuicDriver {
                    kind:
                        QuicDriverErrorKind::Io {
                            kind: io::ErrorKind::PermissionDenied,
                            ..
                        },
                    endpoint_lost: false,
                    message,
                },
            ) => {
                assert!(
                    message.contains("injected H3 transport socket failure"),
                    "unexpected message: {message}"
                );
            }
            (
                Self::EndpointDrop,
                HttpProtocolError::QuicDriver {
                    kind: QuicDriverErrorKind::Stopped,
                    endpoint_lost: true,
                    ..
                },
            ) => {}
            (
                Self::ReadIo,
                HttpProtocolError::QuicDriver {
                    kind:
                        QuicDriverErrorKind::Io {
                            kind: io::ErrorKind::PermissionDenied,
                            ..
                        },
                    endpoint_lost: true,
                    message,
                },
            ) => {
                assert!(
                    message.contains("injected H3 transport socket failure"),
                    "unexpected message: {message}"
                );
            }
            _ => panic!("expected {self:?}, found {protocol:?}"),
        }
    }

    #[cfg(any(feature = "tokio", feature = "smol"))]
    fn check_termination(self, outcome: &DriverTermination) {
        match (self, outcome) {
            (Self::ConnectionDrop, DriverTermination::Stopped) => {}
            (Self::WriteIo, DriverTermination::Io(error)) => assert_socket_fault(error),
            (Self::EndpointDrop, DriverTermination::EndpointLost(cause)) => {
                assert!(matches!(&**cause, DriverTermination::Stopped));
            }
            (Self::ReadIo, DriverTermination::EndpointLost(cause)) => {
                let DriverTermination::Io(error) = &**cause else {
                    panic!("{cause:?}")
                };
                assert_socket_fault(error);
            }
            _ => panic!("expected {self:?}, found {outcome:?}"),
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
fn assert_socket_fault(error: &io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<SocketFault>()
            .is_some()
    );
}

#[cfg(any(feature = "tokio", feature = "smol"))]
#[derive(Clone, Copy, Debug)]
enum ResponseMode {
    PendingSse,
    CompleteBody,
    CompleteHeaders,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn exchange_failure<R: RuntimePoll>(failure: Failure, mode: ResponseMode) {
    let runtime = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
    let (endpoint, connection, peer) = pair_with_client_runtime::<R>(runtime.clone(), 16).await;
    let (sibling, sibling_peer) = connect_pair(&endpoint).await;
    let retained = connection.clone();
    let receipt = connection.driver().clone();
    let (acked, response_acked) = oneshot::channel();
    let (request_received, received) = oneshot::channel();
    let (respond, responding) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let (done, server_done) = oneshot::channel();
    R::spawn_send(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        request_received.send(()).unwrap();
        responding.await.unwrap();
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 11]).await.unwrap();
        send.write_all(b"data: one\n\n").await.unwrap();
        if !matches!(mode, ResponseMode::PendingSse) {
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
        }
        acked.send(()).unwrap();
        let _ = released.await;
        drop((send, recv, control, peer));
        let _ = done.send(());
    });
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let uri: http::Uri = "https://localhost/events".parse().unwrap();
    let request = http::Request::post(uri.clone())
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let mut received = Box::pin(received);
    let mut sending = Box::pin(send_on_h3::<R>(sender, request, uri, None, None));
    within::<R, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        received.as_mut().poll(cx)
    }))
    .await
    .unwrap();
    respond.send(()).unwrap();
    let mut response = if matches!(mode, ResponseMode::CompleteHeaders) {
        None
    } else {
        Some(within::<R, _>(sending.as_mut()).await.unwrap())
    };
    within::<R, _>(response_acked).await.unwrap();
    let mut sse = if matches!(mode, ResponseMode::PendingSse) {
        let mut sse = response.take().unwrap().into_sse_stream();
        let crate::sse::SseEvent::Message(event) =
            within::<R, _>(sse.next()).await.unwrap().unwrap()
        else {
            unreachable!()
        };
        assert_eq!(event.data, "one");
        Some(sse)
    } else {
        None
    };
    assert!(!dropped.load(Ordering::SeqCst));
    failure.trigger(&runtime, &retained);
    within::<R, _>(group.drained()).await;
    within::<R, _>(receipt.disposed()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(lifecycle.core.responses.active(), 0);
    assert_eq!(lifecycle.active_requests(), 0);
    failure.check_protocol(&lifecycle.cause().unwrap());
    if let Some(sse) = sse.as_mut() {
        let error = within::<R, _>(sse.next()).await.unwrap().unwrap_err();
        failure.check(&error);
        assert!(sse.next().await.is_none());
    } else {
        let response = match response {
            Some(response) => response,
            None => within::<R, _>(sending.as_mut()).await.unwrap(),
        };
        assert_eq!(
            within::<R, _>(response.text()).await.unwrap(),
            "data: one\n\n"
        );
    }
    drop(sending);
    assert!(!pooled.is_ready());
    if matches!(failure, Failure::ConnectionDrop | Failure::WriteIo) {
        assert!(endpoint.driver().outcome().is_none());
        within::<R, _>(async {
            let mut send = sibling.open_uni().await.unwrap();
            send.write_all(b"healthy").await.unwrap();
            send.finish().unwrap();
            let mut recv = sibling_peer.accept_uni().await.unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), b"healthy");
        })
        .await;
    }
    release.send(()).unwrap();
    within::<R, _>(server_done).await.unwrap();
}

#[cfg(any(feature = "tokio", feature = "smol"))]
#[derive(Clone, Copy, Debug)]
enum OpeningMode {
    Unpolled,
    StreamCredit,
    HeaderWrite,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn parked_opening<R: RuntimePoll>(failure: Failure, mode: OpeningMode) {
    let runtime = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
    let endpoint = endpoint_with_client_runtime::<R>(
        runtime.clone(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        16,
        if matches!(mode, OpeningMode::StreamCredit) {
            0
        } else {
            16
        },
        None,
    );
    let (connection, peer) = connect_pair(&endpoint).await;
    let (sibling, sibling_peer) = connect_pair(&endpoint).await;
    let retained = connection.clone();
    let receipt = connection.driver().clone();
    let poller = runtime.writes.lock().unwrap()[0].clone();
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut retained_sender = sender.clone();
    let lifecycle = sender.lifecycle.clone();
    let streams = sender.active_streams.clone();
    let dropped = Arc::new(AtomicBool::new(false));
    let uri: http::Uri = "https://localhost/parked".parse().unwrap();
    let mut request = http::Request::post(uri.clone())
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    if matches!(mode, OpeningMode::HeaderWrite) {
        request.headers_mut().insert(
            "x-park",
            http::HeaderValue::from_str(&"x".repeat(32768)).unwrap(),
        );
    }
    let mut sending = std::pin::pin!(send_on_h3::<R>(sender, request, uri.clone(), None, None));
    if !matches!(mode, OpeningMode::Unpolled) {
        assert!(
            sending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(lifecycle.core.responses.active(), 0, "{failure:?}/{mode:?}");
    assert_eq!(lifecycle.active_requests(), 2, "raw sender + opening");
    let accepted = if matches!(mode, OpeningMode::HeaderWrite) {
        assert_eq!(
            streams.load(Ordering::SeqCst),
            1,
            "HEADERS must have opened a real stream"
        );
        Some(within::<R, _>(peer.accept_bi()).await.unwrap())
    } else {
        None
    };
    failure.trigger(&runtime, &retained);
    // Never poll `sending` again until after all owner-disposal assertions.
    within::<R, _>(lifecycle.core.tasks.drained()).await;
    within::<R, _>(receipt.disposed()).await;
    assert!(dropped.load(Ordering::SeqCst), "{failure:?}/{mode:?}");
    assert_eq!(lifecycle.active_requests(), 0);
    assert_eq!(streams.load(Ordering::SeqCst), 0);
    assert!(!pooled.is_ready());
    assert!(!retained_sender.is_ready());
    drop(retained);
    assert!(
        poller.poller_owner.lock().unwrap().upgrade().is_none(),
        "parked caller/pool clone still owns the connection I/O: {failure:?}/{mode:?}"
    );
    failure.check(&within::<R, _>(sending.as_mut()).await.unwrap_err());

    let late_dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post(uri.clone())
        .body(crate::body::box_send_body(PendingBody(
            late_dropped.clone(),
        )))
        .unwrap();
    let late = send_on_h3::<R>(&mut retained_sender, request, uri, None, None);
    assert!(
        late_dropped.load(Ordering::SeqCst),
        "late handoff must dispose before first poll"
    );
    failure.check(&within::<R, _>(late).await.unwrap_err());
    if matches!(failure, Failure::ConnectionDrop | Failure::WriteIo) {
        assert!(endpoint.driver().outcome().is_none());
        within::<R, _>(async {
            let mut send = sibling.open_uni().await.unwrap();
            send.write_all(b"healthy").await.unwrap();
            send.finish().unwrap();
            assert_eq!(
                sibling_peer
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(64)
                    .await
                    .unwrap(),
                b"healthy"
            );
        })
        .await;
    }
    drop(accepted);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn scenarios<R: RuntimePoll>() {
    for failure in FAILURES {
        for mode in [
            ResponseMode::PendingSse,
            ResponseMode::CompleteBody,
            ResponseMode::CompleteHeaders,
        ] {
            exchange_failure::<R>(failure, mode).await;
        }
        for mode in [
            OpeningMode::Unpolled,
            OpeningMode::StreamCredit,
            OpeningMode::HeaderWrite,
        ] {
            parked_opening::<R>(failure, mode).await;
        }
        let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
        let (_endpoint, connection, _peer) =
            pair_with_client_runtime::<R>(controlled.clone(), 0).await;
        let retained = connection.clone();
        let mut setup = Box::pin(connect_h3::<R>(connection, None));
        assert!(
            setup
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        failure.trigger(&controlled, &retained);
        let error = within::<R, _>(setup)
            .await
            .err()
            .expect("handshake must fail");
        failure.check(&error);
        assert!(retained.close_reason().is_some());

        // No bidirectional stream credit: failure must wake the request opener
        // even though the peer never grants credit and no receive owner exists.
        let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
        let endpoint = endpoint_with_client_runtime::<R>(
            controlled.clone(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            16,
            0,
            None,
        );
        let (connection, _peer) = connect_pair(&endpoint).await;
        let retained = connection.clone();
        let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let dropped = Arc::new(AtomicBool::new(false));
        let uri: http::Uri = "https://localhost/opening".parse().unwrap();
        let request = http::Request::post(uri.clone())
            .body(crate::body::box_send_body(PendingBody(dropped.clone())))
            .unwrap();
        let mut sending = Box::pin(send_on_h3::<R>(sender, request, uri, None, None));
        assert!(
            sending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        failure.trigger(&controlled, &retained);
        failure.check(&within::<R, _>(sending).await.unwrap_err());
        // The opener can observe the close cause while the driver is still
        // dropping the revoked request outside the registry lock.
        within::<R, _>(group.drained()).await;
        assert!(dropped.load(Ordering::SeqCst), "{failure:?}");
        assert_eq!(sender.lifecycle.active_requests(), 0, "{failure:?}");
    }

    // Commit normal H3 shutdown, then fail QUIC's closing write. The persisted
    // H3 result and the later driver outcome must remain distinct.
    {
        let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
        let (_endpoint, connection, _peer) =
            pair_with_client_runtime::<R>(controlled.clone(), 16).await;
        let retained = connection.clone();
        let pooled = connect_h3::<R>(connection, None).await.unwrap();
        let HttpConnection::H3(sender) = &pooled.conn else {
            unreachable!()
        };
        let lifecycle = sender.lifecycle.clone();
        let write = controlled.writes.lock().unwrap()[0].clone();
        *write.writes.lock().unwrap() = WriteGate::Paused;
        lifecycle.terminate(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(0x100),
                message: "normal H3 shutdown".to_owned(),
            },
            &retained,
        );
        write.trigger();
        let outcome = within::<R, _>(lifecycle.core.driver.terminated()).await;
        Failure::WriteIo.check_termination(&outcome);
        within::<R, _>(lifecycle.core.tasks.drained()).await;
        assert!(lifecycle.cause().unwrap().is_h3_no_error_equivalent());
        // A stream-specific rejection remains replay evidence even after loss.
        let rejection = crate::h3_transport::request::prefer_driver_error(
            crate::h3_transport::request::H3Operation::ReceiveResponse,
            crate::error::AioductError::HttpProtocol(
                crate::h3_transport::error::map_h3_stream_reset(
                    crate::h3_proto::error::H3ErrorCode::H3_REQUEST_REJECTED.value(),
                ),
            ),
            &lifecycle.core,
        );
        assert_eq!(
            crate::h3_transport::replay_evidence(&rejection),
            Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed)
        );
    }

    // Runtime can destroy either task synchronously inside spawn, before the
    // caller obtains Connecting/Endpoint. The persisted cause must still win.
    for discard in [0, 1] {
        let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), discard);
        let endpoint = endpoint_with_client_runtime::<R>(
            controlled,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            16,
            16,
            None,
        );
        let error = within::<R, _>(quic_connect(
            endpoint.client(),
            endpoint.local_addr().unwrap(),
            "localhost",
        ))
        .await
        .unwrap_err();
        Failure::ConnectionDrop.check(&error);
    }

    // Outgoing QUIC setup has not received any handshake packets when its
    // driver is lost. This must not wait for a transport idle timeout.
    let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
    let endpoint = endpoint_with_client_runtime::<R>(
        controlled.clone(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        16,
        16,
        None,
    );
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut setup = Box::pin(quic_connect(
        endpoint.client(),
        sink.local_addr().unwrap(),
        "localhost",
    ));
    assert!(
        setup
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    controlled.cancel(1);
    Failure::ConnectionDrop.check(&within::<R, _>(setup).await.unwrap_err());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn quic_connect(
    endpoint: &QuicEndpoint,
    addr: SocketAddr,
    server_name: &str,
) -> Result<ObservedConnection, crate::AioductError> {
    crate::h3_transport::finish_connect(crate::h3_transport::endpoint::connect_endpoint(
        endpoint,
        addr,
        server_name,
    )?)
    .await
}

struct PausedH3Runtime;

impl RuntimeCompletion for PausedH3Runtime {
    type Mode = crate::mode::SendMode;
    type Sleep = <DevPollRuntime as RuntimeCompletion>::Sleep;
    fn now() -> crate::core::time::MonoTime {
        DevPollRuntime::now()
    }
    fn system_time() -> std::time::SystemTime {
        DevPollRuntime::system_time()
    }
    fn sleep(duration: Duration) -> Self::Sleep {
        DevPollRuntime::sleep(duration)
    }
    fn sleep_until(deadline: crate::core::time::MonoTime) -> Self::Sleep {
        DevPollRuntime::sleep_until(deadline)
    }
    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
        DevPollRuntime::block_on(future)
    }
}

impl RuntimePoll for PausedH3Runtime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        if PARKED_DRIVER.with(|slot| slot.borrow().is_none()) {
            PARKED_DRIVER.with(|slot| *slot.borrow_mut() = Some(Box::pin(future)));
        } else {
            DevPollRuntime::spawn_send(future);
        }
    }
}

#[tokio::test]
async fn cancelled_shared_dial_waits_for_the_unpolled_quic_driver() {
    use crate::h3_transport::{endpoint::SharedEndpoints, quic_client_config};
    let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
    let config = quic_client_config(tls.config().clone()).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let remote = sink.local_addr().unwrap();
    let runtime = ControlledRuntime::new(
        Arc::new(RuntimePollQuic::<DevPollRuntime>::new()),
        usize::MAX,
    );
    let shared = SharedEndpoints::bind(runtime.clone(), &config, Some(remote.ip())).unwrap();
    let (ticket, receipt) = crate::runtime::transport::DialTicket::new();
    let mut candidate =
        Box::pin(shared.connect::<PausedH3Runtime>(ticket, remote, "localhost", None));
    assert!(futures_util::poll!(&mut candidate).is_pending());
    drop(candidate);
    // This current-thread runtime has not polled the QUIC driver since connect() spawned it.
    // Run aioduct's observer first, with the only QuicConnecting already dropped.
    let mut observer = PARKED_DRIVER.with(|slot| slot.borrow_mut().take().unwrap());
    assert!(futures_util::poll!(&mut observer).is_pending());
    let mut disposed = std::pin::pin!(receipt.disposed());
    assert!(futures_util::poll!(&mut disposed).is_pending());
    runtime.cancel(1); // Destroy only the connection driver before its first poll.
    within::<DevPollRuntime, _>(observer).await;
    disposed.await.unwrap();
}

#[tokio::test]
async fn active_read_keeps_io_cause_before_h3_driver_observes_failure() {
    let runtime = ControlledRuntime::new(
        Arc::new(RuntimePollQuic::<DevPollRuntime>::new()),
        usize::MAX,
    );
    let (_endpoint, connection, peer) =
        pair_with_client_runtime::<DevPollRuntime>(runtime.clone(), 16).await;
    let retained = connection.clone();
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
        let _ = released.await;
        drop((send, recv, peer));
    });
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let uri: http::Uri = "https://localhost/events".parse().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post(uri.clone())
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let response = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender, request, uri, None, None,
    ))
    .await
    .unwrap();
    let mut sse = response.into_sse_stream();
    Failure::WriteIo.trigger(&runtime, &retained);
    within::<DevPollRuntime, _>(lifecycle.core.driver.disposed()).await;
    // Unified QUIC+H3 driver finishes H3 supervision synchronously before marking disposed.
    within::<DevPollRuntime, _>(group.drained()).await;
    Failure::WriteIo.check_protocol(&lifecycle.cause().unwrap());
    let item = tokio::time::timeout(Duration::from_secs(5), sse.next())
        .await
        .expect("SSE read stayed pending after the QUIC driver was disposed")
        .expect("SSE ended before reporting the transport error");
    Failure::WriteIo.check(&item.unwrap_err());
    assert!(dropped.load(Ordering::SeqCst));
    release.send(()).unwrap();
    within::<DevPollRuntime, _>(server).await.unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_transport_failure_cleans_h3_and_preserves_results() {
    scenarios::<TokioRuntime>().await;
}

#[tokio::test]
async fn endpoint_loss_wins_even_after_connection_driver_observes_closed_endpoint() {
    for failure in [Failure::EndpointDrop, Failure::ReadIo] {
        let runtime = ControlledRuntime::new(
            Arc::new(RuntimePollQuic::<DevPollRuntime>::new()),
            usize::MAX,
        );
        let (_endpoint, connection, _peer) =
            pair_with_client_runtime::<DevPollRuntime>(runtime.clone(), 16).await;
        let conn_handle = connection.clone();
        let driver = connection.driver().clone();
        failure.trigger(&runtime, &conn_handle);
        let closed = within::<DevPollRuntime, _>(conn_handle.closed()).await;
        assert_eq!(closed, quinn_proto::ConnectionError::LocallyClosed);
        let outcome = within::<DevPollRuntime, _>(driver.terminated()).await;
        let setup_cause = super::super::setup_driver_cause(&outcome, conn_handle.close_reason());
        failure.check_protocol(&setup_cause);
        let preferred =
            super::super::prefer_driver_cause(super::super::transport_cause(closed), &driver);
        failure.check_protocol(&preferred);
        let connect_err =
            within::<DevPollRuntime, _>(connect_h3::<DevPollRuntime>(connection, None))
                .await
                .err()
                .expect("H3 setup must fail after endpoint loss");
        failure.check(&connect_err);
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn dropping_pool_senders_closes_normally<R: RuntimePoll>() {
    let runtime = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
    let (_endpoint, connection, peer) = pair_with_client_runtime::<R>(runtime.clone(), 16).await;
    let receipt = connection.driver().clone();
    let poller = runtime.writes.lock().unwrap()[0].clone();
    let pooled = connect_h3::<R>(connection, None).await.unwrap();
    let HttpConnection::H3(sender) = &pooled.conn else {
        unreachable!()
    };
    let retained_sender = sender.clone();
    let lifecycle = sender.lifecycle.clone();
    drop(pooled);
    assert!(retained_sender.is_ready());
    assert_eq!(lifecycle.active_requests(), 1);
    // The lifecycle and driver retain only a Weak registry entry. They must
    // not keep the last upstream SendRequest alive after the pool drops it.
    drop(retained_sender);
    assert_eq!(lifecycle.active_requests(), 0);
    assert!(matches!(within::<R, _>(peer.closed()).await,
        ServerConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 0x100));
    within::<R, _>(lifecycle.core.tasks.drained()).await;
    within::<R, _>(receipt.disposed()).await;
    assert!(matches!(
        receipt.outcome().as_deref(),
        Some(DriverTermination::Finished(_))
    ));
    assert!(poller.poller_owner.lock().unwrap().upgrade().is_none());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_pool_sender_registry_does_not_keep_a_connection_alive() {
    dropping_pool_senders_closes_normally::<TokioRuntime>().await;
}

#[tokio::test]
async fn single_slot_admits_waiter_after_quic_driver_loss() {
    let (server, _, count) = aioduct_test_server::h3::h3_server().await;
    let url = format!("https://{server}/");
    for (index, failure) in [(1, Failure::ConnectionDrop), (0, Failure::EndpointDrop)] {
        let runtime = ControlledRuntime::new(
            Arc::new(RuntimePollQuic::<DevPollRuntime>::new()),
            usize::MAX,
        );
        let mut client = TestClient::builder()
            .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(crate::Http3Mode::Strict)
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let Some(crate::h3_transport::Endpoints::Exclusive(config)) =
            &mut client.inner_mut().h3_endpoint
        else {
            panic!("a finite physical cap requires an exclusive endpoint");
        };
        config.runtime = runtime.clone();
        let mut first = std::pin::pin!(client.get(url.as_str()).unwrap().send());
        let mut waiter = std::pin::pin!(client.get(url.as_str()).unwrap().send());
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut waiter).is_pending());
        // Only the first candidate has spawned an endpoint and a connection driver.
        assert_eq!(runtime.tasks.lock().unwrap().len(), 2);
        runtime.cancel(index);
        failure.check(&within::<DevPollRuntime, _>(first).await.unwrap_err());
        let response = within::<DevPollRuntime, _>(waiter).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.version(), http::Version::HTTP_3);
    }
    assert_eq!(count.requests(), 2);
}

#[tokio::test]
async fn exclusive_socket_disposal_preserves_abnormal_driver_outcome() {
    use crate::h3_transport::{endpoint::ExclusiveEndpoint, quic_client_config};

    aioduct_test_server::tls::install_crypto_provider();
    let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
    let config = quic_client_config(tls.config().clone()).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let remote = sink.local_addr().unwrap();
    for index in [0, 1] {
        let runtime = ControlledRuntime::new(
            Arc::new(RuntimePollQuic::<DevPollRuntime>::new()),
            usize::MAX,
        );
        let endpoint =
            ExclusiveEndpoint::bind(runtime.clone(), &config, Some(remote.ip()), remote).unwrap();
        let local = endpoint.endpoint.local_addr().unwrap();
        let connecting = endpoint.endpoint.connect(remote, "localhost").unwrap();
        let driver = connecting.driver().clone();
        runtime.cancel(index);
        let outcome = within::<DevPollRuntime, _>(driver.terminated()).await;
        if index == 0 {
            assert!(
                matches!(&*outcome, DriverTermination::EndpointLost(cause) if matches!(**cause, DriverTermination::Stopped))
            );
        } else {
            assert!(matches!(*outcome, DriverTermination::Stopped));
        }
        let mut disposal = std::pin::pin!(endpoint.dispose(Some(&driver)));
        assert!(futures_util::poll!(&mut disposal).is_pending());
        assert_eq!(
            UdpSocket::bind(local).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(connecting);
        within::<DevPollRuntime, _>(disposal).await.unwrap();
        assert!(Arc::ptr_eq(&outcome, &driver.outcome().unwrap()));
        assert_eq!(
            *runtime.sockets.lock().unwrap(),
            [SocketEvent::Bound(local), SocketEvent::Released(local)]
        );
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn candidate_handle_disposal<R: RuntimePoll>(exclusive: bool) {
    use crate::h3_proto::headers::encode_request_headers;
    use crate::h3_transport::{
        Endpoints, ExclusiveConfig, connection::H3ClientDriver, endpoint::SharedEndpoints,
        quic_client_config,
    };
    use crate::runtime::transport::DialTicket;

    let peer = endpoint::<R>(16, 16);
    let remote = peer.local_addr().unwrap();
    let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
    let config = quic_client_config(tls.config().clone()).unwrap();
    let client_runtime: Arc<dyn QuicRuntime> = Arc::new(RuntimePollQuic::<R>::new());
    let endpoints = if exclusive {
        Endpoints::Exclusive(ExclusiveConfig {
            runtime: client_runtime,
            client: config,
            zero_rtt: None,
            local: Some(remote.ip()),
            #[cfg(target_os = "linux")]
            interface: None,
            socket_factory: None,
            max_field_section_size: crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
            sni_enabled: true,
        })
    } else {
        Endpoints::Shared(Box::new(
            SharedEndpoints::bind(client_runtime, &config, Some(remote.ip())).unwrap(),
        ))
    };
    for keep_receive in [true, false] {
        let (ticket, receipt) = DialTicket::new();
        let connect = async {
            match &endpoints {
                Endpoints::Exclusive(ep) => {
                    ep.connect::<R>(ticket, remote, "localhost", None).await
                }
                Endpoints::Shared(ep) => ep.connect::<R>(ticket, remote, "localhost", None).await,
            }
        };
        let (connected, server) = futures_util::future::join(connect, async {
            peer.accept().await.unwrap().await.unwrap()
        })
        .await;
        let handshake = connected.unwrap();
        let local = server.remote_address();
        if let Endpoints::Shared(ep) = &endpoints {
            assert_eq!(local, ep.for_addr(remote).unwrap().local_addr().unwrap());
        }
        let driver = handshake.connection.driver().clone();
        let (h3_driver, sender) = H3ClientDriver::new(
            &handshake.connection,
            crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
            crate::clock::MonoClock::for_runtime::<R>(),
        )
        .await
        .unwrap();
        handshake.disarm();
        let wire = encode_request_headers(
            &http::Method::GET,
            &"https://localhost/".parse().unwrap(),
            &http::HeaderMap::new(),
            None,
            None,
            None,
        )
        .unwrap();
        let opened = sender
            .open_request(wire, http::Method::GET, None, None, None)
            .await
            .unwrap();
        let stopped = opened.stopped;
        let recv = opened.recv;
        drop((h3_driver, sender, opened.send));
        server.close(0u32.into(), b"done");
        driver.disposed().await;
        let mut disposed = std::pin::pin!(receipt.disposed());
        // Upstream can drop its socket reference while the stream keeps the QUIC core.
        if keep_receive {
            drop(stopped);
            assert!(futures_util::poll!(&mut disposed).is_pending());
            drop(recv);
        } else {
            drop(recv);
            assert!(futures_util::poll!(&mut disposed).is_pending());
            drop(stopped);
        }
        disposed.await.unwrap();
        if exclusive {
            UdpSocket::bind(local).expect("the exclusive socket must also be gone");
        } else {
            assert_eq!(
                UdpSocket::bind(local).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn candidate_joins_its_stream_handles_on_tokio() {
    for exclusive in [false, true] {
        within::<TokioRuntime, _>(candidate_handle_disposal::<TokioRuntime>(exclusive)).await;
    }
}

#[cfg(feature = "smol")]
#[test]
fn candidate_joins_its_stream_handles_on_smol() {
    use crate::runtime::SmolRuntime;
    for exclusive in [false, true] {
        smol::block_on(within::<SmolRuntime, _>(candidate_handle_disposal::<
            SmolRuntime,
        >(exclusive)));
    }
}

#[cfg(feature = "smol")]
#[test]
fn smol_pool_sender_registry_does_not_keep_a_connection_alive() {
    smol::block_on(dropping_pool_senders_closes_normally::<
        crate::runtime::SmolRuntime,
    >());
}

#[cfg(feature = "smol")]
#[test]
fn smol_transport_failure_cleans_h3_and_preserves_results() {
    smol::block_on(scenarios::<crate::runtime::SmolRuntime>());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn retirement_with_buffered_upload<R: RuntimePoll>() {
    use crate::pool::{ActiveStreamPermit, ConnectionPool, PoolKey};
    use bytes::Buf as _;
    use futures_util::StreamExt as _;

    for abandon_response in [false, true] {
        let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
        let (_endpoint, connection, peer) =
            pair_with_client_runtime::<R>(controlled.clone(), 16).await;
        let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
        let pool = ConnectionPool::for_runtime::<R>()
            .with_max_active_streams_per_connection(Some(std::num::NonZeroUsize::MIN));
        let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
        R::spawn_send(pool.track_exchanges(&key, &mut pooled, true));
        let Some(ActiveStreamPermit::H3(lease)) = pooled.take_active_stream_permit() else {
            unreachable!()
        };
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let lifecycle = sender.lifecycle.clone();
        let group = &lifecycle.core.tasks;
        let (body, frames) = futures_channel::mpsc::unbounded();
        // The single-frame body reaches local EOF without dropping the producer.
        // Its channel closes when the upload task releases the request body.
        let body_stream =
            crate::body::box_send_body(http_body_util::StreamBody::new(frames.take(1)));
        let uri: http::Uri = "https://localhost/early".parse().unwrap();
        let request = http::Request::post(uri.clone()).body(body_stream).unwrap();
        let (response, (_server, mut receive)) = futures_util::future::join(
            send_on_h3::<R>(sender, request, uri, None, Some(lease)),
            async {
                let mut server = H3ServerConnection::new(peer.clone()).await.unwrap();
                let request = server.accept().await.unwrap().unwrap();
                let (_, mut stream) = request.resolve_request().await.unwrap();
                stream.send_response(http::Response::new(())).await.unwrap();
                if !abandon_response {
                    stream.finish().await.unwrap();
                }
                (server, stream)
            },
        )
        .await;
        let response = response.unwrap();
        let unread = if abandon_response {
            Some(response)
        } else {
            assert!(response.bytes().await.unwrap().is_empty());
            None
        };
        let write = controlled.writes.lock().unwrap()[0].clone();
        *write.writes.lock().unwrap() = WriteGate::Paused;
        let tail = Bytes::from_static(b"after the response");
        body.unbounded_send(Ok(http_body::Frame::data(tail.clone())))
            .unwrap();
        while !body.is_closed() || *write.writes.lock().unwrap() != WriteGate::Parked {
            R::sleep(Duration::from_millis(1)).await;
        }
        assert!(
            !group.is_closing(),
            "local FIN must not close the connection"
        );
        if abandon_response {
            drop(unread);
            // Cancellation can retire the connection even if the FIN never leaves.
            group.drained().await;
        }
        *write.writes.lock().unwrap() = WriteGate::Open;
        write.waker.wake();
        if !abandon_response {
            let mut received = Vec::new();
            while let Some(mut data) = receive.recv_data().await.unwrap() {
                received.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            assert_eq!(received, tail);
            group.drained().await;
        }
        assert!(lifecycle.cause().unwrap().is_h3_no_error_equivalent());
        let closed = peer.closed().await;
        assert!(
            matches!(closed, ServerConnectionError::ApplicationClosed(ref reason)
            if reason.error_code.into_inner() == H3Code::H3_NO_ERROR.value()),
            "{closed:?}"
        );
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_h3_retirement_protects_buffered_upload_and_allows_cancellation() {
    within::<TokioRuntime, _>(retirement_with_buffered_upload::<TokioRuntime>()).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_h3_retirement_protects_buffered_upload_and_allows_cancellation() {
    use crate::runtime::SmolRuntime;
    smol::block_on(within::<SmolRuntime, _>(retirement_with_buffered_upload::<
        SmolRuntime,
    >()));
}

// One bidirectional QUIC stream, with no HTTP/3 control streams. Every
// MAX_STREAM_DATA sent by the client therefore belongs to this exchange.
#[cfg(any(feature = "tokio", feature = "smol"))]
async fn finished_stream_has_buffered_credit<R: RuntimePoll>() {
    let peer_endpoint = endpoint::<R>(0, 1);
    let controlled = ControlledRuntime::new(Arc::new(RuntimePollQuic::<R>::new()), usize::MAX);
    let sock: Arc<dyn H3UdpSocket> = Arc::from(
        controlled
            .wrap_udp_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap(),
    );
    let mut client_endpoint = QuicEndpoint::new(
        quinn_proto::EndpointConfig::default(),
        sock,
        controlled.clone(),
    );
    let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
    let mut config = crate::h3_transport::quic_client_config(tls.config().clone()).unwrap();
    let mut transport = quinn_proto::TransportConfig::default();
    transport.stream_receive_window(4096u32.into());
    config.transport_config(Arc::new(transport));
    client_endpoint.set_default_client_config(config);
    let (client, peer) = futures_util::future::join(
        client_endpoint
            .connect(peer_endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { peer_endpoint.accept().await.unwrap().await },
    )
    .await;
    let (client, peer) = (client.unwrap(), peer.unwrap());
    let (mut request, mut response) = client.open_bi().await.unwrap();
    request.write_all(b"request").await.unwrap();
    request.finish().unwrap();
    let (mut reply, mut received) = peer.accept_bi().await.unwrap();
    assert_eq!(received.read_to_end(7).await.unwrap(), b"request");
    assert_eq!(request.stopped().await.unwrap(), None);
    drop(request);

    // Reading one eighth of the window queues a credit update. The peer
    // can still send the last byte and FIN within the original window.
    reply.write_all(&[0; 512]).await.unwrap();
    response.read_exact(&mut [0; 511]).await.unwrap();
    let write = controlled.writes.lock().unwrap()[0].clone();
    *write.writes.lock().unwrap() = WriteGate::Paused;
    // An ACK or other datagram can reach the write gate before our credit
    // update. Exercise that ordering on both executors.
    client
        .send_datagram(Bytes::from_static(b"earlier packet"))
        .unwrap();
    while *write.writes.lock().unwrap() != WriteGate::Parked {
        R::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(client.stats().frame_tx.max_stream_data, 0);
    response.read_exact(&mut [0; 1]).await.unwrap();
    loop {
        // Once parked, the QUIC driver holds this exact transmit until we permit it.
        // Release earlier batches one at a time, keeping the credit parked.
        let parked = *write.writes.lock().unwrap() == WriteGate::Parked;
        if parked {
            if client.stats().frame_tx.max_stream_data != 0 {
                break;
            }
            *write.writes.lock().unwrap() = WriteGate::PassOne;
            write.waker.wake();
        }
        R::sleep(Duration::from_millis(1)).await;
    }
    reply.write_all(b"!").await.unwrap();
    reply.finish().unwrap();
    assert_eq!(response.read_to_end(1).await.unwrap(), b"!");
    drop(response);
    assert_eq!(peer.stats().frame_rx.max_stream_data, 0);

    // The packet was still in the client's QUIC driver after both local
    // handles were destroyed. Only now allow its first actual UDP write.
    *write.writes.lock().unwrap() = WriteGate::Open;
    write.waker.wake();
    while peer.stats().frame_rx.max_stream_data == 0 {
        R::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(reply.stopped().await.unwrap(), None);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_finished_quic_stream_can_still_have_buffered_credit() {
    within::<TokioRuntime, _>(finished_stream_has_buffered_credit::<TokioRuntime>()).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_finished_quic_stream_can_still_have_buffered_credit() {
    use crate::runtime::SmolRuntime;
    smol::block_on(within::<SmolRuntime, _>(
        finished_stream_has_buffered_credit::<SmolRuntime>(),
    ));
}
