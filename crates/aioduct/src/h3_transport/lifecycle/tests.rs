#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct_test_server::h3::quic::{
    Connection as ServerConnection, ConnectionError as ServerConnectionError,
    HandshakeData as ServerHandshakeData, ReadError as ServerReadError,
};
#[cfg(any(feature = "tokio", feature = "smol"))]
use aioduct_test_server::h3::quic::{
    RecvStream as ServerRecvStream, SendStream as ServerSendStream,
};
use aioduct_test_server::h3::{
    Code as H3Code, RequestResolver as H3RequestResolver, ServerConnection as H3ServerConnection,
    StreamError as H3StreamError,
};
use bytes::Bytes;
use futures_channel::oneshot;
use http_body_util::BodyExt;

use crate::body::BoxBodySend;
use crate::h3_transport::test_peer::{TestPeer, endpoint, endpoint_with_client_runtime};
use crate::h3_transport::{connect_h3, send_on_h3};
use crate::pool::HttpConnection;
use crate::quic::driver_state::DriverTermination;
use crate::quic::{
    BoxUnitFuture, QuicConnection as ObservedConnection, QuicRuntime, RuntimePollQuic,
};
#[cfg(feature = "tokio")]
use crate::runtime::TokioRuntime;
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
use crate::runtime::{RuntimeCompletion, RuntimePoll};
use crate::{HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicDriverErrorKind};

type TestClient = crate::HttpEngine<DevPollRuntime, DevTcpConnector>;

struct PendingBody(Arc<AtomicBool>);

impl http_body::Body for PendingBody {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, crate::AioductError>>> {
        Poll::Pending
    }
}

impl Drop for PendingBody {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

mod recovery;
mod rfc9114;
mod transport;

async fn pair<R: RuntimePoll>(uni_credit: u32) -> (TestPeer, ObservedConnection, ServerConnection) {
    let endpoint = endpoint::<R>(uni_credit, 16);
    let (client, peer) = connect_pair(&endpoint).await;
    (endpoint, client, peer)
}

async fn pair_with_client_runtime<R: RuntimePoll>(
    client_runtime: Arc<dyn QuicRuntime>,
    uni_credit: u32,
) -> (TestPeer, ObservedConnection, ServerConnection) {
    let endpoint = endpoint_with_client_runtime::<R>(
        client_runtime,
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        uni_credit,
        16,
        None,
    );
    let (client, peer) = connect_pair(&endpoint).await;
    (endpoint, client, peer)
}

async fn connect_pair(endpoint: &TestPeer) -> (ObservedConnection, ServerConnection) {
    let (client, peer) = futures_util::future::join(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await },
    )
    .await;
    (client.unwrap(), peer.unwrap())
}

async fn within<R: RuntimePoll, F: Future>(future: F) -> F::Output {
    crate::timeout::race_deadline(future, R::sleep(Duration::from_secs(5)))
        .await
        .expect("H3 lifecycle operation did not complete")
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn completed_response_survives_driver_close<R: RuntimePoll>(wait_for_headers: bool) {
    let (_endpoint, connection, peer) = pair::<R>(16).await;
    let (acked, response_acked) = oneshot::channel();
    let (close, closing) = oneshot::channel();
    let (request_received, received) = oneshot::channel();
    let (respond, responding) = oneshot::channel();
    R::spawn_send(async move {
        let mut control = peer.open_uni().await.unwrap();
        // Control stream type, SETTINGS frame, zero-length settings payload.
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        request_received.send(()).unwrap();
        responding.await.unwrap();
        // HEADERS with QPACK's literal static :status=200, then DATA and FIN.
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 8]).await.unwrap();
        send.write_all(b"complete").await.unwrap();
        send.finish().unwrap();
        assert_eq!(send.stopped().await.unwrap(), None);
        acked.send(()).unwrap();
        closing.await.unwrap();
        peer.close(quinn_proto::VarInt::from_u32(0x100), b"response complete");
        drop(control);
    });
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let body = crate::body::box_send_body(PendingBody(dropped.clone()));
    let uri: http::Uri = "https://localhost/response".parse().unwrap();
    let request = http::Request::post(uri.clone()).body(body).unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let responses = sender.lifecycle.core.responses.clone();
    let mut received = Box::pin(received);
    let mut sending = Box::pin(send_on_h3::<R>(sender, request, uri, None, None));
    within::<R, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        received.as_mut().poll(cx)
    }))
    .await
    .unwrap();
    respond.send(()).unwrap();
    let response = if wait_for_headers {
        Some(within::<R, _>(sending.as_mut()).await.unwrap())
    } else {
        None
    };
    // FIN is ACKed, but the application has not read any response DATA yet.
    within::<R, _>(response_acked).await.unwrap();
    assert!(!dropped.load(Ordering::SeqCst));
    close.send(()).unwrap();
    within::<R, _>(group.drained()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(responses.active(), 0);
    let response = match response {
        Some(response) => response,
        None => within::<R, _>(sending.as_mut()).await.unwrap(),
    };
    drop(sending);
    assert!(!pooled.is_ready());
    assert_eq!(within::<R, _>(response.text()).await.unwrap(), "complete");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_close_disposes_upload_and_preserves_unread_complete_response() {
    completed_response_survives_driver_close::<TokioRuntime>(true).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_close_disposes_upload_and_preserves_unread_complete_response() {
    smol::block_on(completed_response_survives_driver_close::<
        crate::runtime::SmolRuntime,
    >(true));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_close_detaches_unpolled_header_wait_and_preserves_complete_response() {
    completed_response_survives_driver_close::<TokioRuntime>(false).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_close_detaches_unpolled_header_wait_and_preserves_complete_response() {
    smol::block_on(completed_response_survives_driver_close::<
        crate::runtime::SmolRuntime,
    >(false));
}

#[tokio::test]
async fn cancelled_handshake_closes_quic_with_a_retained_handle() {
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(0).await;
    let retained = connection.clone();
    let mut handshake = Box::pin(connect_h3::<DevPollRuntime>(connection, None));
    assert!(
        handshake
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(handshake);
    assert!(matches!(
        retained.close_reason(),
        Some(ServerConnectionError::LocallyClosed)
    ));
    assert!(matches!(
        within::<DevPollRuntime, _>(peer.closed()).await,
        ServerConnectionError::ApplicationClosed(_)
    ));
}

#[tokio::test]
async fn never_polled_handshake_explicitly_closes_quic() {
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(16).await;
    let retained = connection.clone();
    drop(connect_h3::<DevPollRuntime>(connection, None));
    assert!(matches!(
        retained.close_reason(),
        Some(ServerConnectionError::LocallyClosed)
    ));
    assert!(matches!(
        within::<DevPollRuntime, _>(peer.closed()).await,
        ServerConnectionError::ApplicationClosed(_)
    ));
}

#[tokio::test]
async fn abandoned_handshake_preserves_existing_remote_close_cause() {
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(0).await;
    let retained = connection.clone();
    peer.close(quinn_proto::VarInt::from_u32(0x102), b"peer failure");
    within::<DevPollRuntime, _>(connection.closed()).await;
    drop(connect_h3::<DevPollRuntime>(connection, None));
    assert!(
        matches!(retained.close_reason(), Some(ServerConnectionError::ApplicationClosed(close))
        if close.error_code.into_inner() == 0x102)
    );
}

struct DiscardTasks;

thread_local! {
    static PARKED_DRIVER: std::cell::RefCell<Option<BoxUnitFuture>> = const { std::cell::RefCell::new(None) };
}

#[derive(Debug)]
struct AbortableQuicRuntime {
    inner: Arc<dyn QuicRuntime>,
    tasks: std::sync::Mutex<Vec<Option<tokio::task::AbortHandle>>>,
}

impl AbortableQuicRuntime {
    fn new(inner: Arc<dyn QuicRuntime>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            tasks: std::sync::Mutex::default(),
        })
    }

    fn abort(&self, index: usize) {
        if let Some(handle) = self.tasks.lock().unwrap()[index].take() {
            handle.abort();
        }
    }
}

impl QuicRuntime for AbortableQuicRuntime {
    fn now(&self) -> crate::core::time::MonoTime {
        self.inner.now()
    }

    fn sleep_until(&self, deadline: crate::core::time::MonoTime) -> BoxUnitFuture {
        self.inner.sleep_until(deadline)
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> std::io::Result<Box<dyn crate::H3UdpSocket>> {
        self.inner.wrap_udp_socket(socket)
    }

    fn spawn(&self, mut future: BoxUnitFuture) {
        let index = {
            let mut tasks = self.tasks.lock().unwrap();
            let idx = tasks.len();
            tasks.push(None);
            idx
        };
        let handle = tokio::spawn(async move {
            future.as_mut().await;
        })
        .abort_handle();
        self.tasks.lock().unwrap()[index] = Some(handle);
    }
}

#[tokio::test]
async fn lost_upload_waits_for_driver_outcome_instead_of_inventing_internal_error() {
    let (_endpoint, connection, _peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DiscardTasks>(connection, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post("https://localhost/pending")
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    // `DiscardTasks` drops the spawned per-request upload task immediately.
    // The unified QUIC+H3 driver must wake on `group.close()` and commit the
    // driver-stopped outcome rather than synthesizing an internal upload error.
    let error = within::<DevPollRuntime, _>(send_on_h3::<DiscardTasks>(
        sender,
        request,
        "https://localhost/pending".parse().unwrap(),
        None,
        None,
    ))
    .await
    .unwrap_err();
    within::<DevPollRuntime, _>(group.drained()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert!(error.to_string().contains("driver stopped"), "{error}");
    assert_eq!(lifecycle.core.responses.active(), 0);
}

#[cfg(debug_assertions)]
#[tokio::test]
#[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
async fn send_on_h3_panics_in_debug_on_runtime_mismatch() {
    let (_endpoint, connection, _peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let request = http::Request::get("https://localhost/mismatch")
        .body(crate::body::box_send_body(
            http_body_util::Empty::<Bytes>::new().map_err(|never| match never {}),
        ))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let _ = send_on_h3::<DiscardTasks>(
        sender,
        request,
        "https://localhost/mismatch".parse().unwrap(),
        None,
        None,
    )
    .await;
}

#[tokio::test]
async fn lost_h3_driver_detaches_retained_sse_and_pending_upload() {
    let runtime = AbortableQuicRuntime::new(Arc::new(RuntimePollQuic::<DevPollRuntime>::new()));
    let (_endpoint, connection, peer) =
        pair_with_client_runtime::<DevPollRuntime>(runtime.clone(), 16).await;
    let retained = connection.clone();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 11]).await.unwrap();
        send.write_all(b"data: one\n\n").await.unwrap();
        // Retain the stream without FIN until the client aborts its unified
        // connection driver and completes its assertions; an aborted driver
        // cannot emit `CONNECTION_CLOSE` on the wire, so waiting on
        // `peer.closed()` would depend on an incidental PTO/stateless-reset
        // race when the client ACKed the first event before abort.
        let _ = done_rx.await;
        drop((send, recv, control));
    });
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post("https://localhost/events")
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let response = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        request,
        "https://localhost/events".parse().unwrap(),
        None,
        None,
    ))
    .await
    .unwrap();
    let mut sse = response.into_sse_stream();
    let crate::sse::SseEvent::Message(first) = within::<DevPollRuntime, _>(sse.next())
        .await
        .unwrap()
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(first.data, "one");
    let mut next = Box::pin(sse.next());
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    // Abort task 1 (the unified QUIC+H3 connection driver).
    runtime.abort(1);
    within::<DevPollRuntime, _>(group.drained()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(lifecycle.core.responses.active(), 0);
    assert!(matches!(
        retained.close_reason(),
        Some(quinn_proto::ConnectionError::LocallyClosed)
    ));
    let error = within::<DevPollRuntime, _>(next)
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("driver stopped"), "{error}");
    assert!(sse.next().await.is_none());
    drop(retained);
    drop(pooled);
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
}

impl RuntimeCompletion for DiscardTasks {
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

impl RuntimePoll for DiscardTasks {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        drop(future);
    }
}

#[tokio::test]
async fn unpolled_driver_loss_is_persistent_and_explicitly_closes_quic() {
    let runtime = AbortableQuicRuntime::new(Arc::new(RuntimePollQuic::<DevPollRuntime>::new()));
    let (_endpoint, connection, _peer) =
        pair_with_client_runtime::<DevPollRuntime>(runtime.clone(), 16).await;
    let retained = connection.clone();
    let driver_receipt = connection.driver().clone();
    let clock = crate::clock::MonoClock::for_runtime::<DevPollRuntime>();
    let prepared = crate::h3_transport::prepare_h3_with_group::<crate::mode::SendMode>(
        crate::h3_transport::lifecycle::HandshakeGuard::new(connection),
        None,
        crate::runtime::task_group::TaskGroup::default(),
        crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
        clock,
        clock.now(),
    )
    .await
    .unwrap();
    // Abort the unified connection driver before activate() attaches the H3
    // driver task; attach_driver_task must synchronously finalize the unpolled
    // H3 supervisor and mark the connection unusable.
    runtime.abort(1);
    within::<DevPollRuntime, _>(driver_receipt.disposed()).await;
    let pooled = prepared.activate().unwrap().unwrap();
    let group = pooled.task_group.as_ref().unwrap();
    within::<DevPollRuntime, _>(group.drained()).await;
    assert!(!pooled.is_ready());
    assert!(matches!(
        retained.close_reason(),
        Some(quinn_proto::ConnectionError::LocallyClosed)
    ));
    let HttpConnection::H3(sender) = &pooled.conn else {
        unreachable!()
    };
    let cause = sender.lifecycle.cause().unwrap();
    assert!(!cause.is_h3_no_error_equivalent());
    assert!(cause.to_string().contains("driver stopped"));
}

#[test]
fn established_driver_cause_preserves_peer_protocol_close_over_concurrent_driver_fault() {
    let endpoint_lost_io = DriverTermination::EndpointLost(Arc::new(DriverTermination::Io(
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    )));
    let version_fallback =
        quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
            error_code: quinn_proto::VarInt::from_u32(
                HttpProtocolError::H3_VERSION_FALLBACK as u32,
            ),
            reason: Bytes::from_static(b"use h1"),
        });

    assert!(matches!(
        super::established_driver_cause(&endpoint_lost_io, Some(version_fallback)),
        HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        }
    ));
    assert!(matches!(
        super::established_driver_cause(
            &endpoint_lost_io,
            Some(quinn_proto::ConnectionError::TimedOut),
        ),
        HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            ..
        }
    ));
    // Synthetic LocallyClosed from endpoint loss must still yield to the real driver fault.
    assert!(matches!(
        super::established_driver_cause(
            &endpoint_lost_io,
            Some(quinn_proto::ConnectionError::LocallyClosed),
        ),
        HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io {
                kind: std::io::ErrorKind::ConnectionRefused,
                ..
            },
            endpoint_lost: true,
            ..
        }
    ));
}

#[tokio::test]
async fn established_peer_version_fallback_survives_concurrent_endpoint_loss() {
    let runtime = AbortableQuicRuntime::new(Arc::new(RuntimePollQuic::<DevPollRuntime>::new()));
    let (endpoint, connection, peer) =
        pair_with_client_runtime::<DevPollRuntime>(runtime.clone(), 16).await;
    let clock = crate::clock::MonoClock::for_runtime::<DevPollRuntime>();
    let prepared = crate::h3_transport::prepare_h3_with_group::<crate::mode::SendMode>(
        crate::h3_transport::lifecycle::HandshakeGuard::new(connection.clone()),
        None,
        crate::runtime::task_group::TaskGroup::default(),
        crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
        clock,
        clock.now(),
    )
    .await
    .unwrap();
    // Peer closes with H3_VERSION_FALLBACK and the client decodes it into
    // `connection.close_reason()`, then the endpoint driver concurrently fails
    // before `activate()` finalizes the attached H3 supervisor.
    peer.close(
        quinn_proto::VarInt::from_u32(crate::HttpProtocolError::H3_VERSION_FALLBACK as u32),
        b"fallback",
    );
    within::<DevPollRuntime, _>(connection.closed()).await;
    endpoint
        .client()
        .driver()
        .record_io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
    let pooled = prepared.activate().unwrap().unwrap();
    let group = pooled.task_group.as_ref().unwrap();
    within::<DevPollRuntime, _>(group.drained()).await;
    let HttpConnection::H3(sender) = &pooled.conn else {
        unreachable!()
    };
    assert!(matches!(
        sender.lifecycle.cause(),
        Some(HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        })
    ));

    // Also verify `H3ClientSender::resolve_driver_termination` on a live
    // established connection preserves decoded `H3_VERSION_FALLBACK` over
    // concurrent `EndpointLost(Io)`.
    let (endpoint2, connection2, peer2) =
        pair_with_client_runtime::<DevPollRuntime>(runtime, 16).await;
    let pooled2 = connect_h3::<DevPollRuntime>(connection2.clone(), None)
        .await
        .unwrap();
    let raw_sender = match &pooled2.conn {
        HttpConnection::H3(sender) => sender.send_request.clone_raw().unwrap(),
        _ => unreachable!(),
    };
    peer2.close(
        quinn_proto::VarInt::from_u32(HttpProtocolError::H3_VERSION_FALLBACK as u32),
        b"fallback",
    );
    within::<DevPollRuntime, _>(connection2.closed()).await;
    endpoint2
        .client()
        .driver()
        .record_io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
    let resolved =
        raw_sender.resolve_driver_termination(&DriverTermination::EndpointLost(Arc::new(
            DriverTermination::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        )));
    assert!(matches!(
        resolved,
        HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        }
    ));
    drop(raw_sender);
    drop(pooled2);
}
