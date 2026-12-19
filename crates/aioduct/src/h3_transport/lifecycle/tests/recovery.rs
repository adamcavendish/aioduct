use std::sync::atomic::AtomicUsize;

use futures_util::StreamExt as _;

use super::*;
use crate::h3_transport::driver::DriverTermination;
use crate::h3_transport::test_peer::accept_sse;
use crate::h3_transport::{
    H3ReplayEvidence, H3SendOutcome, connection_is_unusable, is_endpoint_failure, replay_evidence,
};
use crate::{HttpProtocolError, HttpProtocolVersion, QuicCloseKind};

mod cancel;
mod deadline;
mod first_byte;
mod partial_headers;
mod peer_close;
mod peer_stop;

#[derive(Debug)]
struct Extension(Arc<()>);
impl Clone for Extension {
    fn clone(&self) -> Self {
        panic!("application extension was cloned into the H3 wire head")
    }
}

fn request(
    uri: &http::Uri,
    identity: Arc<()>,
    polls: Arc<AtomicUsize>,
) -> http::Request<BoxBodySend> {
    let frame = http_body::Frame::data(Bytes::from_static(b"only once"));
    let body = futures_util::stream::once(async move {
        polls.fetch_add(1, Ordering::SeqCst);
        Ok(frame)
    });
    http::Request::post(uri.clone())
        .version(http::Version::HTTP_3)
        .header("x-wire", "original")
        .extension(Extension(identity))
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            body,
        )))
        .unwrap()
}

async fn assert_original(
    request: http::Request<BoxBodySend>,
    uri: &http::Uri,
    identity: &Arc<()>,
    polls: &AtomicUsize,
) {
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri(), uri);
    assert_eq!(request.version(), http::Version::HTTP_3);
    assert_eq!(request.headers()["x-wire"], "original");
    assert!(Arc::ptr_eq(
        &request.extensions().get::<Extension>().unwrap().0,
        identity
    ));
    assert_eq!(
        &request.into_body().collect().await.unwrap().to_bytes()[..],
        b"only once"
    );
    assert_eq!(polls.load(Ordering::SeqCst), 1);
}

async fn peer_settings<R: RuntimePoll>(
    peer: &quinn::Connection,
    control_prefix: &[u8],
) -> (quinn::SendStream, Vec<quinn::RecvStream>) {
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(control_prefix).await.unwrap();
    // Receipt of the client's GREASE stream witnesses processing of SETTINGS.
    let mut critical = Vec::new();
    loop {
        let mut uni = within::<R, _>(peer.accept_uni()).await.unwrap();
        if uni.id().index() == 3 {
            within::<R, _>(uni.read_to_end(4096)).await.unwrap();
            break;
        }
        critical.push(uni);
    }
    (control, critical)
}

async fn oversized_request<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>) {
    let (_endpoint, client, peer) = pair(runtime, 16).await;
    let mut pooled = connect_h3::<R>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    // Control stream, SETTINGS frame, MAX_FIELD_SECTION_SIZE = 1024.
    let _control = peer_settings::<R>(&peer, &[0, 4, 3, 6, 0x44, 0]).await;
    let uri: http::Uri = "https://localhost/headers".parse().unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let mut req = request(&uri, Arc::new(()), polls.clone());
    req.headers_mut().insert(
        "x-large",
        http::HeaderValue::from_str(&"a".repeat(2048)).unwrap(),
    );
    let outcome = within::<R, _>(crate::h3_transport::send_request_pooled::<R, _>(
        sender,
        req,
        uri.clone(),
        None,
        None,
        || panic!("oversized HEADERS were sent"),
    ))
    .await
    .err()
    .unwrap();
    let H3SendOutcome::Failed(error) = outcome else {
        panic!("oversized HEADERS must not recover the one-shot body");
    };
    assert!(
        matches!(
            error.http_protocol(),
            Some(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                message,
            }) if message.contains("1024")
        ),
        "{error:?}"
    );
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(sender.request_streams.active(), 0);
    assert!(!connection_is_unusable(&error));
    assert!(!is_endpoint_failure(&error));
    assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));

    let body =
        crate::body::RequestBody::<crate::mode::SendMode>::from(Bytes::new()).into_box_body();
    let next = send_on_h3::<R>(
        sender,
        http::Request::get(uri.clone()).body(body).unwrap(),
        uri,
        None,
        None,
    );
    let respond = async {
        loop {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            // h3 allocates stream 0 before checking the limit. Only stream 4
            // can carry the next request's HEADERS.
            let bytes = recv.read_to_end(4096).await;
            if recv.id().index() == 0 {
                if let Ok(bytes) = bytes {
                    assert!(bytes.is_empty());
                }
                continue;
            }
            assert_eq!(recv.id().index(), 1);
            assert_eq!(bytes.unwrap().first(), Some(&1));
            send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap(); // :status 200
            send.finish().unwrap();
            break;
        }
    };
    let (response, ()) = within::<R, _>(futures_util::future::join(next, respond)).await;
    assert_eq!(response.unwrap().status(), http::StatusCode::OK);
}

async fn goaway<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>, open_credit: u32) {
    let endpoint = endpoint(runtime, 16, open_credit);
    let (client, peer) = connect_pair(&endpoint).await;
    let mut pooled = within::<R, _>(connect_h3::<R>(client.clone(), None))
        .await
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let streams = sender.request_streams.clone();
    let uri = "https://localhost/upload".parse().unwrap();
    let identity = Arc::new(());
    let (mut control, _critical) = peer_settings::<R>(&peer, &[0, 4, 0]).await;
    client.set_send_window(0);
    // Each future has its own waker. With one credit, one request is blocked
    // on its first write and its siblings are blocked on stream allocation.
    let mut openings = futures_util::stream::FuturesUnordered::new();
    for _ in 0..3 {
        let polls = Arc::new(AtomicUsize::new(0));
        let identity = Arc::new(());
        let opening = crate::h3_transport::send_request_pooled::<R, _>(
            sender,
            request(&uri, identity.clone(), polls.clone()),
            uri.clone(),
            None,
            None,
            || panic!("no HEADERS sent"),
        );
        let uri = uri.clone();
        openings.push(async move {
            let H3SendOutcome::Recovered { error, request } = opening.await.err().unwrap() else {
                panic!("GOAWAY before first byte must recover the exact request");
            };
            assert!(connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
            assert_original(*request, &uri, &identity, &polls).await;
        });
    }
    assert!(futures_util::poll!(openings.next()).is_pending());
    assert_eq!(streams.active(), usize::from(open_credit > 0));
    control.write_all(&[7, 1, 0]).await.unwrap();
    within::<R, _>(async { while openings.next().await.is_some() {} }).await;
    assert_eq!(streams.active(), 0);
    // A send starting after the driver has processed GOAWAY takes h3's
    // method-scoped early return and likewise preserves the exact request.
    let polls = Arc::new(AtomicUsize::new(0));
    let H3SendOutcome::Recovered { error, request } =
        crate::h3_transport::send_request_pooled::<R, _>(
            sender,
            request(&uri, identity.clone(), polls.clone()),
            uri.clone(),
            None,
            None,
            || panic!("late HEADERS"),
        )
        .await
        .err()
        .unwrap()
    else {
        panic!("late GOAWAY send must recover the exact request");
    };
    assert!(connection_is_unusable(&error));
    assert_original(*request, &uri, &identity, &polls).await;
}

#[derive(Clone, Copy, PartialEq)]
enum OpeningEnd {
    Stream(h3::error::Code),
    ConnectionClose,
    IdleTimeout,
}

async fn partial_headers<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>, end: OpeningEnd) {
    // A can send a prefix of HEADERS. B has no bidirectional stream credit.
    let endpoint = crate::h3_transport::test_peer::endpoint_with_timeout(
        runtime,
        16,
        1,
        (end == OpeningEnd::IdleTimeout).then_some(Duration::from_millis(200)),
    );
    let (client, peer) = connect_pair(&endpoint).await;
    let mut pooled = connect_h3::<R>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let uri = "https://localhost/partial".parse().unwrap();
    let unsent_uri = "https://localhost/unsent".parse().unwrap();
    let a_identity = Arc::new(());
    let b_identity = Arc::new(());
    let a_polls = Arc::new(AtomicUsize::new(0));
    let b_polls = Arc::new(AtomicUsize::new(0));
    let mut large = request(&uri, a_identity.clone(), a_polls.clone());
    large.headers_mut().insert(
        "x-large",
        http::HeaderValue::from_str(&"q".repeat(32768)).unwrap(),
    );
    let mut opening_a = Box::pin(crate::h3_transport::send_request_pooled::<R, _>(
        sender,
        large,
        uri.clone(),
        None,
        None,
        || panic!("incomplete HEADERS"),
    ));
    let mut opening_b = Box::pin(crate::h3_transport::send_request_pooled::<R, _>(
        sender,
        request(&unsent_uri, b_identity.clone(), b_polls.clone()),
        unsent_uri.clone(),
        None,
        None,
        || panic!("B not sent"),
    ));
    assert!(futures_util::poll!(&mut opening_a).is_pending());
    assert!(futures_util::poll!(&mut opening_b).is_pending());
    let (mut send, mut recv) = within::<R, _>(peer.accept_bi()).await.unwrap();
    let byte = within::<R, _>(recv.read_chunk(1, true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&byte.bytes[..], &[1]); // HEADERS frame type, before its length.
    let rejected = h3::error::Code::H3_REQUEST_REJECTED;
    if let OpeningEnd::Stream(stream_error) = end {
        let code = quinn::VarInt::from_u64(stream_error.value()).unwrap();
        recv.stop(code).unwrap();
        send.reset(code).unwrap();
        let outcome = within::<R, _>(opening_a).await.err().unwrap();
        if stream_error == rejected {
            let H3SendOutcome::Recovered { error, request } = outcome else {
                panic!("H3_REQUEST_REJECTED must recover the exact request");
            };
            assert!(!connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
            assert_eq!(
                replay_evidence(&error),
                Some(H3ReplayEvidence::ProvenUnprocessed)
            );
            assert_original(*request, &uri, &a_identity, &a_polls).await;
        } else {
            let H3SendOutcome::Failed(error) = outcome else {
                panic!("version fallback cannot return this one-shot POST");
            };
            assert!(!connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
            assert_eq!(
                replay_evidence(&error),
                Some(H3ReplayEvidence::VersionFallback)
            );
            assert_eq!(a_polls.load(Ordering::SeqCst), 0);
        }
        drop(opening_b);
        assert_eq!(b_polls.load(Ordering::SeqCst), 0);
    } else {
        let code = quinn::VarInt::from_u64(rejected.value()).unwrap();
        if end == OpeningEnd::IdleTimeout {
            assert!(matches!(
                within::<R, _>(peer.closed()).await,
                quinn::ConnectionError::TimedOut
            ));
            within::<R, _>(lifecycle.tasks.drained()).await;
        } else {
            peer.close(code, b"connection-wide");
        }
        let (a_outcome, b_outcome) =
            within::<R, _>(futures_util::future::join(opening_a, opening_b)).await;
        let H3SendOutcome::Failed(a_error) = a_outcome.err().unwrap() else {
            panic!("one accepted HEADERS byte forbids zero-write recovery");
        };
        let H3SendOutcome::Recovered {
            error: b_error,
            request: b_request,
        } = b_outcome.err().unwrap()
        else {
            panic!("unsent B must recover its exact request");
        };
        let errors = [a_error, b_error];
        for error in &errors {
            assert!(connection_is_unusable(error));
            assert!(is_endpoint_failure(error));
            assert_eq!(replay_evidence(error), Some(H3ReplayEvidence::Ambiguous));
        }
        assert_original(*b_request, &unsent_uri, &b_identity, &b_polls).await;
        assert_eq!(a_polls.load(Ordering::SeqCst), 0);
        within::<R, _>(lifecycle.tasks.drained()).await;
        assert!(!pooled.is_ready());
        let outcome = within::<R, _>(lifecycle.quinn.terminated()).await;
        let DriverTermination::Finished(Some(exit)) = &*outcome else {
            panic!("unexpected driver outcome: {outcome:?}");
        };
        let cause = lifecycle.cause().unwrap();
        let protocols = [
            errors[0].http_protocol().unwrap(),
            errors[1].http_protocol().unwrap(),
            &cause,
        ];
        match (end, exit) {
            (OpeningEnd::IdleTimeout, quinn::ConnectionError::TimedOut) => {
                for proto in protocols {
                    assert!(
                        matches!(
                            proto,
                            HttpProtocolError::Timeout {
                                version: Some(HttpProtocolVersion::Http3),
                                ..
                            }
                        ),
                        "{proto:?}"
                    );
                }
            }
            // A late packet can elicit a stateless reset once the peer has
            // discarded its idle connection (RFC 9000 §§10.1, 10.3).
            (OpeningEnd::IdleTimeout, quinn::ConnectionError::Reset) => {
                for proto in protocols {
                    assert!(
                        matches!(
                            proto,
                            HttpProtocolError::QuicClosed {
                                kind: QuicCloseKind::Reset,
                                ..
                            }
                        ),
                        "{proto:?}"
                    );
                }
            }
            (OpeningEnd::ConnectionClose, quinn::ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, code);
                assert_eq!(close.reason, b"connection-wide"[..]);
                for proto in protocols {
                    peer_close::assert_application_close(proto, code);
                }
            }
            _ => panic!("unexpected QUIC close: {exit:?}"),
        }
    }
}

async fn boundaries<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>) {
    oversized_request::<R>(runtime.clone()).await;
    for credit in [0, 1] {
        goaway::<R>(runtime.clone(), credit).await;
    }
    for end in [
        OpeningEnd::ConnectionClose,
        OpeningEnd::Stream(h3::error::Code::H3_REQUEST_REJECTED),
        OpeningEnd::Stream(h3::error::Code::H3_VERSION_FALLBACK),
        OpeningEnd::IdleTimeout,
    ] {
        partial_headers::<R>(runtime.clone(), end).await;
    }
    for credit in [1, 2] {
        peer_close::unsent_before_driver::<R>(runtime.clone(), credit).await;
    }
}

//= references/rfc/rfc9114.txt#section-5.4
//= type=test
//# If a connection terminates without a GOAWAY frame, clients MUST
//# assume that any request that was sent, whether in whole or in part,
//# might have been processed.
#[tokio::test]
async fn tokio_opening_recovery_boundaries() {
    boundaries::<TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_multiworker_opening_recovery_boundaries() {
    boundaries::<TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
}
#[cfg(feature = "smol")]
#[test]
fn smol_opening_recovery_boundaries() {
    smol::block_on(boundaries::<crate::runtime::SmolRuntime>(Arc::new(
        quinn::SmolRuntime,
    )));
}

#[cfg(feature = "smol")]
#[test]
fn smol_pool_observes_goaway_received_before_its_watcher_starts() {
    use crate::pool::{ActiveStreamPermit, ConnectionPool, PoolKey};
    use crate::runtime::SmolRuntime;

    smol::block_on(within::<SmolRuntime, _>(async {
        let endpoint = endpoint(Arc::new(quinn::SmolRuntime), 16, 1);
        let (client, peer) = connect_pair(&endpoint).await;
        let mut pooled = connect_h3::<SmolRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let pool = ConnectionPool::new();
        let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
        let watch = pool.track_exchanges(&key, &mut pooled, true);
        let Some(ActiveStreamPermit::H3(lease)) = pooled.take_active_stream_permit() else {
            unreachable!()
        };
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let admission_closed = sender.admission_closed();
        let uri: http::Uri = "https://localhost/live".parse().unwrap();
        let request = http::Request::get(&uri)
            .body(
                crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new())
                    .into_box_body(),
            )
            .unwrap();
        let response = send_on_h3::<SmolRuntime>(sender, request, uri, None, Some(lease));
        pool.checkin(key, pooled);

        let mut h3 =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer.clone()))
                .await
                .unwrap();
        let (response, mut stream) = futures_util::future::join(response, async {
            let resolver = h3.accept().await.unwrap().unwrap();
            let (_, mut stream) = resolver.resolve_request().await.unwrap();
            assert!(stream.recv_data().await.unwrap().is_none());
            stream.send_response(http::Response::new(())).await.unwrap();
            stream
        })
        .await;
        let response = response.unwrap();

        h3.shutdown(1).await.unwrap(); // GOAWAY(4) allows stream 0 to finish.
        admission_closed.await;
        // First poll the pool watcher after the driver has seen GOAWAY. The
        // response owns the sender and exchange while its final DATA is pending.
        watch.await;
        assert!(!group.is_closing());
        let tail = Bytes::from_static(b"after GOAWAY");
        stream.send_data(tail.clone()).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(response.bytes().await.unwrap(), tail);
        group.drained().await;
        assert!(
            matches!(peer.closed().await, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value())
        );
    }));
}

#[derive(Clone, Copy, PartialEq)]
enum AfterGoaway {
    Finish,
    Cancel,
    Deadline,
    FullQueue,
    FirstByteTimeout,
}

// Drive the public client against an h3 peer whose control stream we own.
async fn pooled_goaway(action: AfterGoaway) {
    use crate::{SseEvent, TokioClient};
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 1);
    let address = server.local_addr().unwrap();
    let client = TokioClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_max_waiters(if action == AfterGoaway::FullQueue {
            1
        } else {
            2
        })
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let url = |path| format!("https://{address}/{path}");
    let (first, (_peer, mut h3, mut sse)) = futures_util::future::join(
        client.get(&url("events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = first.unwrap().into_sse_stream();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data=="first")
    );
    let body_polls = Arc::new(AtomicUsize::new(0));
    let uri: http::Uri = url("upload").parse().unwrap();
    let mut b = Box::pin(async {
        if action == AfterGoaway::FirstByteTimeout {
            let incoming = http::Request::post("/upload")
                .header(http::header::HOST, "downstream.example")
                .body(http_body_util::Empty::<Bytes>::new())
                .unwrap();
            return client
                .forward(incoming)
                .upstream(url(""))
                .first_byte_timeout(Duration::from_millis(300))
                .send()
                .await;
        }
        let body = request(&uri, Arc::new(()), body_polls.clone()).into_body();
        let mut post = client
            .post(&url("upload"))
            .unwrap()
            .body_stream(crate::body::StreamingBody::from_box_body(body));
        if action == AfterGoaway::Deadline {
            post = post.timeout(Duration::from_millis(300));
        }
        post.send().await
    });
    assert!(futures_util::poll!(&mut b).is_pending());
    assert_eq!(
        client.pool_stats().checkout_hits,
        1,
        "B must claim before GOAWAY"
    );
    let mut c = Box::pin(client.get(&url("queued")).unwrap().send());
    let queue_c = matches!(action, AfterGoaway::Finish | AfterGoaway::FullQueue);
    if queue_c {
        assert!(futures_util::poll!(&mut c).is_pending());
    }
    h3.shutdown(1).await.unwrap(); // IDs below 4 include A alone.
    if action == AfterGoaway::FullQueue {
        let err = b.as_mut().await.unwrap_err();
        assert_eq!(
            err.pool_limit_kind().unwrap(),
            crate::PoolLimitKind::MaxWaiters
        );
    } else {
        std::future::poll_fn(|cx| {
            assert!(b.as_mut().poll(cx).is_pending());
            if client.pool_stats().stale_reuse_retries == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        if matches!(
            action,
            AfterGoaway::Deadline | AfterGoaway::FirstByteTimeout
        ) {
            tokio::time::pause();
            let error = b.as_mut().await.unwrap_err();
            tokio::time::resume();
            if action == AfterGoaway::FirstByteTimeout {
                assert!(
                    matches!(error, crate::AioductError::ReadTimeout),
                    "{error:?}"
                );
            } else {
                assert!(error.is_timeout());
                assert!(error.pool_limit_kind().is_none(), "{error:?}");
            }
        }
    }
    assert_eq!(body_polls.load(Ordering::SeqCst), 0);
    assert!(
        futures_util::poll!(Box::pin(server.accept())).is_pending(),
        "the live SSE owns the only physical slot"
    );
    let b = if action == AfterGoaway::Finish {
        Some(b)
    } else {
        drop(b);
        None
    };
    sse.send_data(Bytes::from_static(b"data: last\n\n"))
        .await
        .unwrap();
    sse.finish().await.unwrap();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data=="last")
    );
    assert!(events.next().await.is_none());
    if queue_c {
        // B is now a post-claim recovery. C queued before it, so even polling
        // B first cannot let its POST take the next physical connection.
        let respond = async |expected: &'static str| {
            use bytes::Buf as _;
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut h3: h3::server::Connection<_, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
            let (head, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(head.uri().path(), expected);
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            stream.send_response(http::Response::new(())).await.unwrap();
            stream.send_data(Bytes::from(body)).await.unwrap();
            stream.finish().await.unwrap();
            h3
        };
        let serve_c = async {
            let (server, result) = futures_util::future::join(respond("/queued"), c.as_mut()).await;
            let result = result.unwrap().bytes().await.unwrap();
            assert!(result.is_empty());
            drop(server);
        };
        if let Some(mut b) = b {
            tokio::select! { biased;
                result = &mut b => panic!("B passed queued C: {result:?}"),
                () = serve_c => {}
            }
            let (peer, response) = futures_util::future::join(respond("/upload"), b).await;
            assert_eq!(
                response.unwrap().bytes().await.unwrap(),
                Bytes::from_static(b"only once")
            );
            drop(peer);
            assert_eq!(body_polls.load(Ordering::SeqCst), 1);
        } else {
            serve_c.await;
        }
    }
}

#[tokio::test]
async fn public_goaway_recovery_keeps_fifo_deadline_and_live_sse() {
    for action in [
        AfterGoaway::Finish,
        AfterGoaway::Cancel,
        AfterGoaway::Deadline,
        AfterGoaway::FullQueue,
        AfterGoaway::FirstByteTimeout,
    ] {
        // The deadline wrapper drives both the client and the peer on the test thread.
        within::<TokioRuntime, _>(Box::pin(pooled_goaway(action))).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_opening_retries_one_shot_once_beside_live_sse() {
    use crate::{SseEvent, TokioClient};
    use bytes::Buf as _;

    for refuse_again in [false, true] {
        let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 2);
        let origin = format!("https://{}", server.local_addr().unwrap());
        let client = TokioClient::builder()
            .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(true)
            .unwrap()
            .retry(crate::RetryConfig::default().max_retries(0))
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(3)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let (first, (peer, mut h3, mut sse)) = futures_util::future::join(
            client.get(&format!("{origin}/events")).unwrap().send(),
            accept_sse(&server),
        )
        .await;
        let mut events = first.unwrap().into_sse_stream();
        assert!(
            matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "first")
        );

        let uri: http::Uri = format!("{origin}/upload").parse().unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let body = request(&uri, Arc::new(()), polls.clone()).into_body();
        let post = client
            .post(&uri.to_string())
            .unwrap()
            .header_str("x-large", &"q".repeat(32768))
            .unwrap()
            .body_stream(crate::body::StreamingBody::from_box_body(body))
            .send();
        let serve = async {
            let reject = async |index: u64| {
                let (mut send, mut recv) = peer.accept_bi().await.unwrap();
                assert_eq!(recv.id().index(), index);
                assert_eq!(
                    &recv.read_chunk(1, true).await.unwrap().unwrap().bytes[..],
                    &[1]
                );
                assert_eq!(polls.load(Ordering::SeqCst), 0);
                let code = quinn::VarInt::from_u32(0x10b); // H3_REQUEST_REJECTED
                recv.stop(code).unwrap();
                send.reset(code).unwrap();
            };
            reject(1).await;
            if refuse_again {
                reject(2).await;
            } else {
                let (head, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(stream.id().into_inner(), 8);
                assert_eq!(head.method(), http::Method::POST);
                assert_eq!(head.uri().path(), "/upload");
                assert_eq!(head.headers()["x-large"].as_bytes().len(), 32768);
                let mut body = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
                assert_eq!(body, b"only once");
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
            }
        };
        let (result, ()) = within::<TokioRuntime, _>(futures_util::future::join(post, serve)).await;
        if refuse_again {
            let error = result.unwrap_err();
            assert_eq!(
                replay_evidence(error.inner().unwrap_or(&error)),
                Some(H3ReplayEvidence::ProvenUnprocessed)
            );
            assert_eq!(polls.load(Ordering::SeqCst), 0);
        } else {
            let response = result.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            response.bytes().await.unwrap();
            assert_eq!(polls.load(Ordering::SeqCst), 1);
        }
        assert_eq!(client.pool_stats().stale_reuse_retries, 1);
        assert!(futures_util::poll!(Box::pin(server.accept())).is_pending());
        sse.send_data(Bytes::from_static(b"data: last\n\n"))
            .await
            .unwrap();
        sse.finish().await.unwrap();
        assert!(
            matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "last")
        );
        assert!(events.next().await.is_none());
    }
}
