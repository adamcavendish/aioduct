use std::future::Future as _;
#[cfg(feature = "tokio")]
use std::sync::Arc;
#[cfg(any(feature = "tokio", feature = "smol"))]
use std::sync::Mutex;
use std::task::Poll;

#[cfg(not(feature = "tokio"))]
use aioduct_test_server::TokioIo;
#[cfg(feature = "tokio")]
use http_body_util::BodyExt as _;

use super::*;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::body::BoxBodySend;
#[cfg(feature = "tokio")]
use crate::client::replay::RequestReplayPolicy;
#[cfg(feature = "tokio")]
use crate::client::{BodyReplayability, HttpEngineSend};
use crate::observer::{
    ConnectionAcquisitionEvent, Interest, NoopConnectionObservation, Observer, PoolLookupResult,
    RequestInfo, RequestObservation,
};
use crate::pool::{PoolKey, PooledConnection};
#[cfg(feature = "tokio")]
use crate::pool::{ProtocolHint, ProxyRoute};
#[cfg(feature = "tokio")]
use crate::runtime::executor::poll_executor;
#[cfg(feature = "tokio")]
use crate::runtime::tokio_rt::{TcpConnector, TokioIo, TokioRuntime};

mod contract;

#[cfg(feature = "tokio")]
type Core = HttpEngineCore<BoxBodySend>;

#[cfg(feature = "tokio")]
fn test_request_body(bytes: &'static [u8]) -> BoxBodySend {
    crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from_static(bytes)).map_err(|never| match never {}),
    )
}

#[cfg(feature = "tokio")]
async fn assert_recovered_request(
    mut pooled: PooledConnection<BoxBodySend>,
    uri: http::Uri,
    expected_uri: &str,
) {
    for already_submitted in [false, true] {
        let retry = crate::client::RetryDispatch::default();
        if already_submitted {
            assert!(retry.hand_to_hyper());
        }
        let request = http::Request::post("/upload")
            .extension(retry.clone())
            .body(test_request_body(b"one-shot-upload"))
            .unwrap();
        let result = Core::try_send_on_pooled_connection::<crate::mode::SendMode>(
            &mut pooled,
            request,
            uri.clone(),
        )
        .await;
        let recovered = match result {
            Err(
                PooledSendOutcome::PreSubmitRejected { request, .. }
                | PooledSendOutcome::Recovered { request, .. },
            ) => *request,
            Ok(_) => panic!("closed pooled dispatcher unexpectedly returned a response"),
            Err(PooledSendOutcome::Failed(error)) => {
                panic!("closed pooled dispatcher did not return the exact request: {error}")
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Err(PooledSendOutcome::ZeroRttRejected) => {
                panic!("unexpected 0-RTT rejection on H1/H2 pooled dispatcher")
            }
        };

        assert_eq!(
            retry.is_submitted(),
            already_submitted,
            "returning the intact request preserves its prior handoff state"
        );
        assert_eq!(recovered.method(), http::Method::POST);
        assert_eq!(recovered.uri(), expected_uri);
        assert_eq!(
            recovered.into_body().collect().await.unwrap().to_bytes(),
            bytes::Bytes::from_static(b"one-shot-upload")
        );
    }
    let retry = crate::client::RetryDispatch::default();
    let request = http::Request::post("/upload")
        .extension(retry.clone())
        .body(test_request_body(b"one-shot-upload"))
        .unwrap();
    // The fresh dispatch entry point also refunds an intact Hyper return.
    Core::send_on_connection::<crate::mode::SendMode>(&mut pooled, request, uri)
        .await
        .unwrap_err();
    assert!(!retry.is_submitted());
    assert_eq!(pooled.requests_served(), 0);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn pooled_h1_rejection_recovers_exact_unsent_request() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    drop(connection);
    drop(server_io);

    assert_recovered_request(
        PooledConnection::new_h1(sender),
        "http://example.com/upload".parse().unwrap(),
        "/upload",
    )
    .await;
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn pooled_h1_recovery_strips_synthesized_host_and_keeps_explicit_host() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    drop(connection);
    drop(server_io);

    let mut pooled = PooledConnection::new_h1(sender);
    let uri: http::Uri = "http://example.com:8080/upload".parse().unwrap();

    // Synthesized Host is stripped on recovery without allocating Extensions.
    let request = http::Request::get("/upload")
        .body(test_request_body(b""))
        .unwrap();
    let Err(PooledSendOutcome::Recovered { request, .. }) = Core::try_send_on_pooled_connection::<
        crate::mode::SendMode,
    >(&mut pooled, request, uri.clone())
    .await
    else {
        panic!("closed H1 sender should recover unsent request");
    };
    assert!(!request.headers().contains_key(http::header::HOST));
    assert!(request.extensions().is_empty());

    // Explicit Host header is preserved on recovery.
    let request = http::Request::get("/upload")
        .header(http::header::HOST, "override.example")
        .body(test_request_body(b""))
        .unwrap();
    let Err(PooledSendOutcome::Recovered { request, .. }) =
        Core::try_send_on_pooled_connection::<crate::mode::SendMode>(&mut pooled, request, uri)
            .await
    else {
        panic!("closed H1 sender should recover unsent request");
    };
    assert_eq!(request.headers()[http::header::HOST], "override.example");
    assert!(request.extensions().is_empty());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn pooled_h1_recovery_strips_synthesized_te_connection_for_h2_and_h1_retry() {
    let make_closed_h1 = || async {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .expect("h1 handshake");
        drop(connection);
        drop(server_io);
        PooledConnection::new_h1(sender)
    };

    let uri: http::Uri = "https://example.com/trailers".parse().unwrap();

    // 1. Recovering a DeferredTe::Trailers request from a closed pooled H1
    //    connection strips the synthesized `Connection: TE` so a subsequent
    //    HTTP/2 attempt succeeds without failing header validation.
    let mut closed_h1 = make_closed_h1().await;
    let request = http::Request::get("/trailers")
        .extension(crate::forward::dispatch_plan::DeferredTe::Trailers)
        .body(test_request_body(b""))
        .unwrap();
    let Err(PooledSendOutcome::Recovered { request, .. }) = Core::try_send_on_pooled_connection::<
        crate::mode::SendMode,
    >(
        &mut closed_h1, request, uri.clone()
    )
    .await
    else {
        panic!("closed H1 sender should recover unsent request");
    };
    assert!(
        !request.headers().contains_key(http::header::CONNECTION),
        "synthesized Connection: TE must be stripped on H1 recovery"
    );

    let (client_io, server_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(poll_executor::<TokioRuntime>())
            .serve_connection(
                TokioIo::new(server_io),
                hyper::service::service_fn(
                    |req: http::Request<hyper::body::Incoming>| async move {
                        assert!(!req.headers().contains_key(http::header::CONNECTION));
                        assert_eq!(req.headers()[http::header::TE], "trailers");
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"h2-ok")),
                        ))
                    },
                ),
            )
            .await;
    });
    let (h2_sender, h2_driver) = crate::h2_transport::handshake::<
        TokioRuntime,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(TokioIo::new(client_io), None);
    let driver_task = tokio::spawn(h2_driver);
    let mut pooled_h2 = PooledConnection::new_h2(h2_sender);
    let response = Core::try_send_on_pooled_connection::<crate::mode::SendMode>(
        &mut pooled_h2,
        *request,
        uri.clone(),
    )
    .await
    .unwrap_or_else(|err| panic!("H2 retry after H1 recovery failed: {}", err.into_error()));
    assert_eq!(response.text().await.unwrap(), "h2-ok");
    drop(pooled_h2);
    let _ = driver_task.await;
    let _ = server.await;

    // 2. Recovering onto another healthy H1 connection re-synthesizes
    //    `Connection: TE` + `TE: trailers`.
    let mut closed_h1 = make_closed_h1().await;
    let request = http::Request::get("/trailers")
        .extension(crate::forward::dispatch_plan::DeferredTe::Trailers)
        .body(test_request_body(b""))
        .unwrap();
    let Err(PooledSendOutcome::Recovered { request, .. }) = Core::try_send_on_pooled_connection::<
        crate::mode::SendMode,
    >(
        &mut closed_h1, request, uri.clone()
    )
    .await
    else {
        panic!("closed H1 sender should recover unsent request");
    };
    let (h1_client_io, h1_server_io) = tokio::io::duplex(8192);
    let h1_server = tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(h1_server_io),
                hyper::service::service_fn(
                    |req: http::Request<hyper::body::Incoming>| async move {
                        assert_eq!(req.headers()[http::header::CONNECTION], "TE");
                        assert_eq!(req.headers()[http::header::TE], "trailers");
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"h1-ok")),
                        ))
                    },
                ),
            )
            .await;
    });
    let (h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(h1_client_io))
        .await
        .expect("h1 handshake");
    let h1_conn_task = tokio::spawn(h1_conn);
    let mut pooled_h1 = PooledConnection::new_h1(h1_sender);
    let response = Core::try_send_on_pooled_connection::<crate::mode::SendMode>(
        &mut pooled_h1,
        *request,
        uri.clone(),
    )
    .await
    .unwrap_or_else(|err| panic!("H1 retry after H1 recovery failed: {}", err.into_error()));
    assert_eq!(response.text().await.unwrap(), "h1-ok");
    drop(pooled_h1);
    let _ = h1_conn_task.await;
    let _ = h1_server.await;

    // 3. A pre-existing Connection header (e.g. injected by a request hook)
    //    is NOT stripped on recovery so HTTP/2 still rejects it as invalid.
    let mut closed_h1 = make_closed_h1().await;
    let request = http::Request::get("/trailers")
        .header(http::header::CONNECTION, "keep-alive")
        .extension(crate::forward::dispatch_plan::DeferredTe::Trailers)
        .body(test_request_body(b""))
        .unwrap();
    let Err(PooledSendOutcome::Recovered { mut request, .. }) =
        Core::try_send_on_pooled_connection::<crate::mode::SendMode>(&mut closed_h1, request, uri)
            .await
    else {
        panic!("closed H1 sender should recover unsent request");
    };
    assert!(request.headers().contains_key(http::header::CONNECTION));
    let (client_io, _server_io) = tokio::io::duplex(65536);
    let (h2_sender, _h2_driver) = crate::h2_transport::handshake::<
        TokioRuntime,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(TokioIo::new(client_io), None);
    let pooled_h2 = PooledConnection::new_h2(h2_sender);
    let err = Core::finalize_deferred_request_headers(&mut request, &pooled_h2).unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(_)),
        "expected InvalidHeader for pre-existing Connection header on H2, got {err}"
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn pooled_h2_rejection_recovers_exact_unsent_request() {
    let (client_io, server_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(poll_executor::<TokioRuntime>())
            .serve_connection(
                TokioIo::new(server_io),
                hyper::service::service_fn(|_request| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<bytes::Bytes>::new(),
                    ))
                }),
            )
            .await;
    });

    let (sender, connection) = crate::h2_transport::handshake::<
        TokioRuntime,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(TokioIo::new(client_io), None);
    drop(connection);

    // Pre-submit rejection returns the exact untouched request without mutating
    // its URI, version, or deferred headers.
    let uri = "https://example.com/upload";
    assert_recovered_request(
        PooledConnection::new_h2(sender),
        uri.parse().unwrap(),
        "/upload",
    )
    .await;

    // Pre-submit rejection after remote GOAWAY also marks the stream provably unprocessed.
    let (goaway_client_io, _goaway_server_io) = tokio::io::duplex(65536);
    let (goaway_sender, _goaway_driver) = crate::h2_transport::handshake::<
        TokioRuntime,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(TokioIo::new(goaway_client_io), None);
    goaway_sender.control().mark_goaway(
        crate::h2_transport::state::RemoteGoAwayInfo {
            last_stream_id: 1,
            error_code: 0,
        },
        crate::core::time::MonoTime::ZERO,
    );
    let mut goaway_pooled = PooledConnection::new_h2(goaway_sender);
    let goaway_uri: http::Uri = "https://example.com/goaway-pre-submit".parse().unwrap();
    let goaway_req = http::Request::post(goaway_uri.clone())
        .body(test_request_body(b"once"))
        .unwrap();
    let Err(PooledSendOutcome::PreSubmitRejected { error, request }) =
        Core::try_send_on_pooled_connection::<crate::mode::SendMode>(
            &mut goaway_pooled,
            goaway_req,
            goaway_uri,
        )
        .await
    else {
        panic!("expected PreSubmitRejected after remote GOAWAY");
    };
    assert!(goaway_pooled.h2_stream_proven_unprocessed);
    assert!(
        error
            .http_protocol()
            .is_some_and(crate::HttpProtocolError::is_remote_h2_goaway)
    );
    assert_eq!(
        request.into_body().collect().await.unwrap().to_bytes(),
        bytes::Bytes::from_static(b"once")
    );
    server.abort();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn remote_h2_goaway_alone_cannot_authorize_post_replay() {
    let (client_io, server_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let (request, reply) = conn.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::POST);
        conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
        let _ = conn.accept().await;
        drop(reply);
    });
    let (sender, connection) = crate::h2_transport::handshake::<
        TokioRuntime,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(TokioIo::new(client_io), None);
    let driver = tokio::spawn(connection);
    let mut conn = PooledConnection::new_h2(sender);
    let uri: http::Uri = "https://example.test/upload".parse().unwrap();
    let request = http::Request::post(uri.clone())
        .body(test_request_body(b"post"))
        .unwrap();
    let result =
        Core::try_send_on_pooled_connection::<crate::mode::SendMode>(&mut conn, request, uri).await;
    let Err(PooledSendOutcome::Failed(error)) = result else {
        panic!("the peer accepted the POST");
    };
    driver.await.unwrap();
    assert!(
        error
            .http_protocol()
            .is_some_and(crate::HttpProtocolError::is_remote_h2_goaway),
        "{error:?}"
    );
    let reason = Core::stale_replay_reason(&conn, &error).unwrap();
    assert!(
        !RequestReplayPolicy::new(&http::Method::POST, BodyReplayability::Replayable)
            .permits(reason)
    );
    assert!(RequestReplayPolicy::new(&http::Method::GET, BodyReplayability::Empty).permits(reason));
    assert!(Core::should_evict_after_send_failure(&conn, &error));
    server.await.unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn pooled_h1_failure_after_serialization_does_not_recover_request() {
    use tokio::io::AsyncReadExt as _;

    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut buf = [0_u8; 1024];
        while !received
            .windows(b"one-shot-upload".len())
            .any(|window| window == b"one-shot-upload")
        {
            let read = server_io.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "client closed before serializing the request body");
            received.extend_from_slice(&buf[..read]);
        }
    });

    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut pooled = PooledConnection::new_h1(sender);
    let request = http::Request::post("/upload")
        .header(http::header::HOST, "example.com")
        .header(http::header::CONTENT_LENGTH, "15")
        .body(test_request_body(b"one-shot-upload"))
        .unwrap();
    let uri = "http://example.com/upload".parse().unwrap();

    let result =
        Core::try_send_on_pooled_connection::<crate::mode::SendMode>(&mut pooled, request, uri)
            .await;
    match result {
        Err(PooledSendOutcome::Failed(_)) => {}
        Err(PooledSendOutcome::PreSubmitRejected { .. } | PooledSendOutcome::Recovered { .. }) => {
            panic!("request was recovered after its body reached the transport")
        }
        Ok(_) => panic!("server closed without sending a response"),
        #[cfg(all(feature = "http3", feature = "rustls"))]
        Err(PooledSendOutcome::ZeroRttRejected) => {
            panic!("unexpected 0-RTT rejection on H1 pooled dispatcher")
        }
    }
    assert_eq!(pooled.requests_served(), 1);
    server.await.unwrap();
    driver.await.unwrap();
}

#[cfg(any(feature = "tokio", feature = "smol"))]
struct DropDispatchOnHit<D> {
    drivers: Mutex<Vec<D>>,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<D: Send + 'static> Observer for DropDispatchOnHit<D> {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;
    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
        (
            Interest::CONNECTION_ACQUISITION,
            Self {
                drivers: Mutex::new(std::mem::take(&mut *self.drivers.lock().unwrap())),
            },
        )
    }

    fn begin_connection(&self) -> (Interest, NoopConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<D: Send + 'static> RequestObservation for DropDispatchOnHit<D> {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        if matches!(
            event,
            ConnectionAcquisitionEvent::PoolLookup {
                result: PoolLookupResult::Hit,
                ..
            }
        ) {
            drop(self.drivers.lock().unwrap().pop());
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn h1_closed_after_checkout<B>() -> (
    PooledConnection<B>,
    DropDispatchOnHit<impl std::any::Any + Send>,
)
where
    B: http_body::Body<Data = bytes::Bytes, Error = crate::AioductError> + Send + 'static,
{
    // Make the sender ready at checkout, then drop its connection driver from
    // the checkout observer to force the readiness-to-dispatch race.
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (sender, connection) =
        hyper::client::conn::http1::handshake::<_, B>(TokioIo::new(client_io))
            .await
            .expect("h1 handshake");
    let mut connection = Box::pin(connection);
    std::future::poll_fn(|cx| {
        assert!(connection.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    let observer = DropDispatchOnHit {
        drivers: Mutex::new(vec![(connection, server_io)]),
    };
    (PooledConnection::new_h1(sender), observer)
}

#[cfg(feature = "compio")]
static NEXT_LOCAL_HIT_DRIVER_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(feature = "compio")]
thread_local! {
    static LOCAL_HIT_DRIVERS: std::cell::RefCell<
        std::collections::HashMap<u64, Box<dyn std::any::Any>>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
}

#[cfg(feature = "compio")]
fn take_local_hit_driver(id: u64) {
    let driver = LOCAL_HIT_DRIVERS
        .try_with(|drivers| drivers.borrow_mut().remove(&id))
        .ok()
        .flatten();
    drop(driver);
}

#[cfg(feature = "compio")]
#[derive(Clone, Copy)]
struct DropLocalDispatchOnHit(u64);

#[cfg(feature = "compio")]
impl Observer for DropLocalDispatchOnHit {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
        (Interest::CONNECTION_ACQUISITION, *self)
    }

    fn begin_connection(&self) -> (Interest, NoopConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

#[cfg(feature = "compio")]
impl RequestObservation for DropLocalDispatchOnHit {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        if matches!(
            event,
            ConnectionAcquisitionEvent::PoolLookup {
                result: PoolLookupResult::Hit,
                ..
            }
        ) {
            take_local_hit_driver(self.0);
        }
    }
}

#[cfg(feature = "compio")]
#[must_use]
struct LocalHitDriversGuard {
    id: u64,
    _not_send: std::marker::PhantomData<*const ()>,
}

#[cfg(feature = "compio")]
impl Drop for LocalHitDriversGuard {
    fn drop(&mut self) {
        take_local_hit_driver(self.id);
    }
}

#[cfg(feature = "compio")]
async fn h1_closed_after_checkout_local() -> (
    PooledConnection<crate::body::BoxBodyLocal>,
    DropLocalDispatchOnHit,
    LocalHitDriversGuard,
) {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (sender, connection) =
        hyper::client::conn::http1::handshake::<_, crate::body::BoxBodyLocal>(TokioIo::new(
            client_io,
        ))
        .await
        .expect("h1 handshake");
    let mut connection = Box::pin(connection);
    std::future::poll_fn(|cx| {
        assert!(connection.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    let id = NEXT_LOCAL_HIT_DRIVER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    LOCAL_HIT_DRIVERS.with(|drivers| {
        drivers
            .borrow_mut()
            .insert(id, Box::new((connection, server_io)));
    });
    (
        PooledConnection::new_h1(sender),
        DropLocalDispatchOnHit(id),
        LocalHitDriversGuard {
            id,
            _not_send: std::marker::PhantomData,
        },
    )
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn exact_h2_return_from_a_second_sender_is_terminal() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/upload");
    let key = PoolKey::with_hint_and_route(
        http::uri::Scheme::HTTP,
        addr.to_string().parse().unwrap(),
        ProtocolHint::H2c,
        ProxyRoute::DIRECT,
    );
    let mut drivers = Vec::new();
    let mut connections = Vec::new();
    for _ in 0..2 {
        let (io, peer) = tokio::io::duplex(65536);
        let (sender, driver) = crate::h2_transport::handshake::<
            TokioRuntime,
            _,
            crate::pool::H2Body<BoxBodySend>,
        >(TokioIo::new(io), None);
        connections.push(PooledConnection::new_h2(sender));
        drivers.push((driver, peer));
    }
    let engine = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .observer(DropDispatchOnHit {
            drivers: Mutex::new(drivers),
        })
        .retry(crate::RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    for connection in connections {
        engine.inner.core.pool.checkin(key.clone(), connection);
    }
    let error: AioductError = engine
        .post(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .body_stream(crate::body::StreamingBody::from_box_body(
            test_request_body(b"one shot"),
        ))
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.http_protocol(),
            Some(crate::HttpProtocolError::ConnectionClosed { .. })
        ),
        "{error:?}"
    );
    let stats = engine.pool_stats();
    assert_eq!((stats.checkout_hits, stats.stale_reuse_retries), (2, 1));
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn exact_h1_recovery_dispatches_one_shot_body_fresh_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let received_tx = Arc::new(Mutex::new(Some(received_tx)));
    let origin = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let received_tx = received_tx.clone();
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let received_tx = received_tx.clone();
                    async move {
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        if let Some(sender) = received_tx.lock().unwrap().take() {
                            let _ = sender.send(body);
                        }
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .header(http::header::CONNECTION, "close")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    b"fresh",
                                )))
                                .unwrap(),
                        )
                    }
                }),
            )
            .await
            .unwrap();
    });

    let (pooled, observer) = h1_closed_after_checkout().await;
    let engine = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .observer(observer)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let uri: http::Uri = format!("http://{addr}/upload").parse().unwrap();
    let pool_key = PoolKey::with_hint_and_route(
        http::uri::Scheme::HTTP,
        uri.authority().unwrap().clone(),
        ProtocolHint::Auto,
        ProxyRoute::DIRECT,
    );
    engine.inner.core.pool.checkin(pool_key, pooled);

    let stream = futures_util::stream::iter([Ok::<_, crate::AioductError>(
        hyper::body::Frame::data(bytes::Bytes::from_static(b"one-shot-upload")),
    )]);
    let body: BoxBodySend = crate::body::box_send_body(http_body_util::StreamBody::new(stream));
    let request = http::Request::post("/upload")
        .header(http::header::HOST, addr.to_string())
        .header(http::header::CONTENT_LENGTH, "15")
        .body(body)
        .unwrap();

    let observation = crate::observer::RequestObservationHandle::new(
        engine.observer.as_ref(),
        RequestInfo {
            method: request.method(),
            initial_uri: &uri,
        },
        None,
    )
    .unwrap();
    let attempt_observer = observation.attempt_observer().unwrap();
    let response = engine
        .inner
        .execute_single(
            request,
            crate::client::ExecuteSingleContext {
                original_uri: &uri,
                protocol_hint: ProtocolHint::Auto,
                replay_body: None,
                timeouts: crate::client::AttemptTimeouts::with_clock(
                    engine.inner.core.clock.clock_for_runtime::<TokioRuntime>(),
                    Some(std::time::Duration::from_secs(5)),
                    None,
                ),
                write_timeout: None,
                first_byte_timeout: Some(std::time::Duration::from_secs(5)),
                force_addr: None,
                sign_stale_retries: false,
                body_replayability: BodyReplayability::OneShot,
                attempt_observer: Some(&attempt_observer),
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        )
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "fresh");
    assert_eq!(
        received_rx.await.unwrap(),
        bytes::Bytes::from_static(b"one-shot-upload")
    );
    assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
    origin.await.unwrap();
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn version_fallback_redials_with_http11_when_the_borrowed_sender_goes_stale() {
    let (quic, h3_count) = version_fallback_peer().await;
    let (origin, _, tcp) = aioduct_test_server::tls::tls_server_with(
        &[b"h2", b"http/1.1"],
        aioduct_test_server::h1::hello,
    )
    .await;
    let (pooled, observer) = h1_closed_after_checkout().await;
    let engine = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .observer(observer)
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .alt_svc_h3(true)
        .pool_max_connections_per_key(1)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://{origin}/fallback");
    let uri: Uri = url.parse().unwrap();
    let mut advertisement = http::HeaderMap::new();
    advertisement.insert(
        http::header::ALT_SVC,
        format!("h3=\":{}\"", quic.port()).parse().unwrap(),
    );
    engine
        .inner
        .core
        .cache_alt_svc(&uri, &advertisement, std::time::Duration::ZERO);
    let auto = PoolKey::new(http::uri::Scheme::HTTPS, uri.authority().unwrap().clone());
    engine.inner.core.pool.checkin(auto, pooled);

    let response = engine.get(&url).unwrap().send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    response.bytes().await.unwrap();
    assert_eq!(
        (h3_count.requests(), tcp.connections(), tcp.requests()),
        (1, 1, 1)
    );
    let stats = engine.pool_stats();
    assert_eq!(stats.stale_reuse_retries, 1);
    assert!(
        stats
            .hosts
            .iter()
            .any(|host| host.protocol_hint == "Http1" && host.connections == 1)
    );
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
async fn version_fallback_peer() -> (std::net::SocketAddr, aioduct_test_server::ConnectionCounter) {
    let (quic, _, h3_count) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        Arc::new(aioduct_test_server::h3::TransportConfig::default()),
        |_, mut stream, _| async move {
            stream.stop_stream(aioduct_test_server::h3::Code::H3_VERSION_FALLBACK)
        },
    )
    .await;
    (quic, h3_count)
}

#[cfg(feature = "tokio")]
mod first_byte;
