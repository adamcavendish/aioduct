use std::sync::Barrier;
use std::time::Duration;

use futures_util::future::join;
use quinn::{ConnectionError as QuinnConnectionError, Runtime as _, TransportErrorCode};

use super::*;
use crate::h3_transport::endpoint::SharedEndpoints;
use crate::h3_transport::test_peer::endpoint;
use crate::h3_transport::{
    finish_connect, handshake, lifecycle, permits_tcp_fallback, quinn_client_config,
};
use crate::runtime::{RuntimePoll, TokioRuntime};
use crate::tls::RustlsConnector;
use crate::{HttpProtocolError, PeerOrigin};

async fn marked_stream(peer: quinn::Connection) -> (u8, quinn::Connection, quinn::SendStream) {
    let (send, mut recv) = peer.accept_bi().await.unwrap();
    let mut mark = [0];
    recv.read_exact(&mut mark).await.unwrap();
    (mark[0], peer, send)
}

async fn concurrent_dials<R: RuntimePoll>(inner: Arc<dyn quinn::Runtime>) {
    let test = async {
        let endpoint = endpoint(inner, 16, 16);
        let remote = endpoint.local_addr().unwrap();
        let gate = Barrier::new(2);
        let handle = tokio::runtime::Handle::try_current().ok();
        let dial = || {
            let _enter = handle.as_ref().map(tokio::runtime::Handle::enter);
            gate.wait();
            endpoint.connect(remote, "localhost").unwrap()
        };
        let (a, b) = std::thread::scope(|scope| {
            let first = scope.spawn(dial);
            let second = dial();
            (first.join().unwrap(), second)
        });
        let (clients, peers) = join(join(a, b), async {
            let first = endpoint.accept().await.unwrap().accept().unwrap();
            let second = endpoint.accept().await.unwrap().accept().unwrap();
            join(first, second).await
        })
        .await;
        let (a, b) = (clients.0.unwrap(), clients.1.unwrap());
        let (mut tx_a, _rx_a) = a.open_bi().await.unwrap();
        let (mut tx_b, mut rx_b) = b.open_bi().await.unwrap();
        tx_a.write_all(b"A").await.unwrap();
        tx_b.write_all(b"B").await.unwrap();
        let (first, second) = join(
            marked_stream(peers.0.unwrap()),
            marked_stream(peers.1.unwrap()),
        )
        .await;
        let (peer_a, mut peer_b) = if first.0 == b'A' {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!((peer_a.0, peer_b.0), (b'A', b'B'));
        peer_a.1.close(0x110u32.into(), b"A");
        assert!(matches!(&*a.driver.terminated().await,
            DriverTermination::Finished(Some(QuinnConnectionError::ApplicationClosed(close)))
            if close.error_code == 0x110u32.into() && close.reason.as_ref() == b"A"
        ));
        assert!(b.driver.outcome().is_none());
        assert!(endpoint.driver.outcome().is_none());
        peer_b.2.write_all(b"B").await.unwrap();
        let mut reply = [0];
        rx_b.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, *b"B");
    };
    crate::timeout::race_deadline(test, R::sleep(Duration::from_secs(15)))
        .await
        .expect("concurrent QUIC dials stalled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_same_address_dials_have_independent_drivers() {
    concurrent_dials::<TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_concurrent_same_address_dials_have_independent_drivers() {
    smol::block_on(concurrent_dials::<crate::runtime::SmolRuntime>(Arc::new(
        quinn::SmolRuntime,
    )));
}

#[test]
fn construction_requires_one_driver_and_discards_unsubmitted_work_on_error() {
    let runtime = DriverRuntime {
        inner: Arc::new(quinn::TokioRuntime),
        server: false,
    };
    for n in [0, 2] {
        let owners = Arc::new(());
        let driver = Driver::endpoint();
        let result = runtime.construct(&driver, || -> io::Result<()> {
            for _ in 0..n {
                let owner = owners.clone();
                runtime.spawn(Box::pin(async move { drop(owner) }));
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(Arc::strong_count(&owners), 1);
    }
}

#[test]
fn udp_errors_follow_quinn_operation_and_actual_poll_owner() {
    let endpoint = Driver::endpoint();
    let a = endpoint.connection();
    let b = endpoint.connection();
    let check = |driver: &Driver, operation: SocketOperation, kind| {
        POLLING.set(driver, || {
            assert_eq!(operation.record(io::Error::from(kind)).kind(), kind);
        });
    };
    check(
        &endpoint,
        SocketOperation::Send,
        io::ErrorKind::PermissionDenied,
    );
    check(
        &endpoint,
        SocketOperation::Receive,
        io::ErrorKind::ConnectionReset,
    );
    check(&a, SocketOperation::Send, io::ErrorKind::WouldBlock);
    assert!(a.outcome().is_none() && b.outcome().is_none() && endpoint.outcome().is_none());

    #[derive(Debug, thiserror::Error)]
    #[error("injected socket write")]
    struct WriteError;
    POLLING.set(&a, || {
        SocketOperation::Send.record(io::Error::new(io::ErrorKind::PermissionDenied, WriteError));
    });
    let exit = a.outcome().unwrap();
    let DriverTermination::Io(original) = &*exit else {
        panic!("expected DriverTermination::Io, got {exit:?}");
    };
    assert!(original.get_ref().unwrap().is::<WriteError>());
    assert!(b.outcome().is_none() && endpoint.outcome().is_none());
    POLLING.set(&endpoint, || {
        let error = SocketOperation::Receive.record(io::Error::from_raw_os_error(13));
        assert_eq!(error.raw_os_error(), Some(13));
    });
    assert!(
        matches!(&*b.outcome().unwrap(), DriverTermination::EndpointLost(root)
        if matches!(&**root, DriverTermination::Io(error) if error.raw_os_error() == Some(13)))
    );
    assert!(Arc::ptr_eq(&exit, &a.outcome().unwrap()));
}

#[test]
fn cancellation_wakes_parked_work_before_a_blocked_driver_destructor_returns() {
    use std::sync::mpsc;
    use std::task::{Wake, Waker};

    struct Flag(AtomicBool);
    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }
    struct BlockDrop(mpsc::Sender<()>, mpsc::Receiver<()>);
    impl Drop for BlockDrop {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            let _ = self.1.recv_timeout(Duration::from_secs(5));
        }
    }
    let (entered, entering_drop) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let guard = BlockDrop(entered, released);
    let driver = Driver::endpoint();
    let task = DriverTask {
        driver: driver.clone(),
        future: Some(Box::pin(async move {
            std::future::pending::<()>().await;
            drop(guard);
        })),
    };
    let wake = Arc::new(Flag(AtomicBool::new(false)));
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    let mut ended = std::pin::pin!(driver.terminated());
    let mut disposed = std::pin::pin!(driver.disposed());
    assert!(ended.as_mut().poll(&mut cx).is_pending());
    assert!(disposed.as_mut().poll(&mut cx).is_pending());
    let stopping = std::thread::spawn(move || drop(task));
    entering_drop.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(wake.0.load(Ordering::Acquire));
    assert!(
        matches!(ended.as_mut().poll(&mut cx), Poll::Ready(exit) if matches!(*exit, DriverTermination::Stopped))
    );
    assert!(disposed.as_mut().poll(&mut cx).is_pending());
    release.send(()).unwrap();
    stopping.join().unwrap();
    assert!(disposed.as_mut().poll(&mut cx).is_ready());
}

#[test]
fn setup_preserves_a_fatal_quic_close_in_either_driver_poll_order() {
    let driver = Driver::endpoint();
    driver.record(DriverTermination::Io(Arc::new(
        io::ErrorKind::ConnectionRefused.into(),
    )));
    let exit = driver.outcome().unwrap();
    let crypto = QuinnConnectionError::TransportError(TransportErrorCode::crypto(42).into());
    for cause in [
        lifecycle::setup_driver_cause(exit.clone(), Some(crypto.clone())),
        lifecycle::prefer_quinn_cause(lifecycle::transport_cause(crypto), &driver),
    ] {
        let error = lifecycle::connection_error(cause);
        assert!(!permits_tcp_fallback(&error));
        assert!(matches!(
            error.http_protocol(),
            Some(HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Local,
                error_code,
                ..
            }) if *error_code == u64::from(TransportErrorCode::crypto(42))
        ));
    }
    let local = lifecycle::setup_driver_cause(exit, Some(QuinnConnectionError::LocallyClosed));
    assert!(permits_tcp_fallback(&lifecycle::connection_error(local)));
}

#[tokio::test]
async fn tokio_h3_ready_crypto_error_survives_concurrent_udp_refusal() {
    aioduct_test_server::tls::install_crypto_provider();
    let tls = RustlsConnector::with_webpki_roots();
    let config = quinn_client_config(tls.config().clone()).unwrap();
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 16);
    let remote = server.local_addr().unwrap();
    let shared =
        SharedEndpoints::bind(Arc::new(quinn::TokioRuntime), &config, Some(remote.ip())).unwrap();
    let client = shared.for_addr(remote).unwrap();
    let connecting = client.connect(remote, "localhost").unwrap();
    // Leave Connecting unpolled until the peer sees the certificate alert.
    let peer_error = tokio::time::timeout(Duration::from_secs(5), async {
        server.accept().await.unwrap().await.unwrap_err()
    })
    .await
    .unwrap();
    assert!(
        matches!(peer_error, QuinnConnectionError::ConnectionClosed(c) if (0x100..0x200).contains(&u64::from(c.error_code)))
    );
    assert!(connecting.driver.outcome().is_none());
    POLLING.set(&client.driver, || {
        let _ = SocketOperation::Receive.record(io::Error::from(io::ErrorKind::ConnectionRefused));
    });
    let error = finish_connect(connecting).await.unwrap_err();
    assert!(
        !handshake::retryable(&error),
        "retryable TLS failure: {error:?}"
    );
    assert!(matches!(
        error.http_protocol(),
        Some(HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Local,
            error_code,
            ..
        }) if (0x100..0x200).contains(error_code)
    ));
}
