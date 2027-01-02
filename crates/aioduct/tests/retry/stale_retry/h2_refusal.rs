use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::Notify;

#[derive(Default)]
struct Trace {
    connections: usize,
    requests: Vec<(usize, u32, String)>,
}

struct Peer {
    url: String,
    trace: Arc<Mutex<Trace>>,
    finish_events: Arc<Notify>,
    refuse: Arc<Notify>,
    goaway_request: Arc<Notify>,
}

impl Peer {
    async fn start() -> Self {
        Self::with_transport("http", |tcp| std::future::ready(Ok(tcp))).await
    }

    async fn with_transport<S, F, T>(scheme: &str, accept: F) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        F: Fn(tokio::net::TcpStream) -> T + Send + 'static,
        T: Future<Output = std::io::Result<S>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("{scheme}://{}", listener.local_addr().unwrap());
        let trace = Arc::new(Mutex::new(Trace::default()));
        let finish_events = Arc::new(Notify::new());
        let refuse = Arc::new(Notify::new());
        let gate = refuse.clone();
        let goaway_request = Arc::new(Notify::new());
        let goaway = goaway_request.clone();
        let state = trace.clone();
        let events = finish_events.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let number = {
                    let mut state = state.lock().unwrap();
                    state.connections += 1;
                    state.connections
                };
                let gate = gate.clone();
                let goaway = goaway.clone();
                let state = state.clone();
                let events = events.clone();
                let transport = accept(stream);
                tokio::spawn(async move {
                    let mut stream = transport.await.unwrap();
                    let mut conn = h2::server::handshake(&mut stream).await.unwrap();
                    while let Some(Ok((request, mut reply))) = conn.accept().await {
                        let path = request.uri().path();
                        let first = {
                            let mut state = state.lock().unwrap();
                            let first = !state.requests.iter().any(|(_, _, seen)| seen == path);
                            state
                                .requests
                                .push((number, reply.stream_id().as_u32(), path.into()));
                            first
                        };
                        if first && path == "/tcp-eof" {
                            return;
                        }
                        if first
                            && matches!(path, "/accepted-post" | "/late-goaway" | "/clean-goaway")
                        {
                            if path != "/accepted-post" {
                                goaway.notify_one();
                                gate.notified().await;
                                // `/late-goaway` includes this stream in `last_stream_id` with
                                // INTERNAL_ERROR (ambiguous connection error, RFC 9113 §5.4.1).
                                // `/clean-goaway` sets `last_stream_id` strictly below this stream
                                // with NO_ERROR (provably unprocessed, RFC 9113 §6.8).
                                let cutoff = if path == "/clean-goaway" {
                                    reply.stream_id().as_u32().saturating_sub(2)
                                } else {
                                    reply.stream_id().as_u32()
                                };
                                drop(conn);
                                // Keep TCP open so a reset/EOF cannot be mistaken for GOAWAY.
                                let mut frame = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
                                if path == "/clean-goaway" {
                                    frame[16] = 0;
                                }
                                frame[9..13].copy_from_slice(&cutoff.to_be_bytes());
                                tokio::io::AsyncWriteExt::write_all(&mut stream, &frame)
                                    .await
                                    .unwrap();
                                tokio::io::AsyncWriteExt::flush(&mut stream).await.unwrap();
                                let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                                break;
                            }
                            assert_eq!(request.method(), http::Method::POST);
                            conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                            let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
                            break;
                        } else if path == "/goaway" && first {
                            // The peer processes GOAWAY before acknowledging this PING.
                            conn.graceful_shutdown();
                            let mut ping = conn.ping_pong().unwrap();
                            tokio::spawn(async move {
                                ping.ping(h2::Ping::opaque()).await.unwrap();
                                reply.send_reset(h2::Reason::REFUSED_STREAM);
                            });
                        } else if path == "/gated" && first {
                            let gate = gate.clone();
                            tokio::spawn(async move {
                                gate.notified().await;
                                reply.send_reset(h2::Reason::REFUSED_STREAM);
                            });
                        } else if matches!(path, "/always" | "/oneshot")
                            || (path == "/retry" && first)
                        {
                            reply.send_reset(h2::Reason::REFUSED_STREAM);
                        } else if path == "/cancel" {
                            reply.send_reset(h2::Reason::CANCEL);
                        } else if path == "/events" {
                            let mut send = reply
                                .send_response(
                                    http::Response::builder()
                                        .header("content-type", "text/event-stream")
                                        .body(())
                                        .unwrap(),
                                    false,
                                )
                                .unwrap();
                            let events = events.clone();
                            tokio::spawn(async move {
                                events.notified().await;
                                send.send_data(Bytes::from_static(b"data: alive\n\n"), true)
                                    .unwrap();
                            });
                        } else {
                            tokio::spawn(async move {
                                let mut upload = request.into_body();
                                let mut bytes = Vec::new();
                                while let Some(data) = upload.data().await {
                                    bytes.extend_from_slice(&data.unwrap());
                                }
                                let mut send =
                                    reply.send_response(http::Response::new(()), false).unwrap();
                                send.send_data(Bytes::from(bytes), true).unwrap();
                            });
                        }
                    }
                });
            }
        });
        Self {
            url,
            trace,
            finish_events,
            refuse,
            goaway_request,
        }
    }

    fn assert_trace(&self, expected: &[(usize, u32, &str)]) {
        let trace = self.trace.lock().unwrap();
        let actual: Vec<_> = trace
            .requests
            .iter()
            .map(|(c, s, p)| (*c, *s, p.as_str()))
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(trace.connections, expected.last().unwrap().0);
    }
}

fn is_peer_reset(error: &aioduct::AioductError, reason: h2::Reason) -> bool {
    matches!(
        error.http_protocol(),
        Some(aioduct::HttpProtocolError::Http2Reset {
            origin: aioduct::PeerOrigin::Remote,
            reason_code,
            ..
        }) if *reason_code == u32::from(reason)
    )
}

macro_rules! client {
    ($ty:ty, $build:ident) => {
        <$ty>::builder()
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(8)
            .pool_connection_wait_timeout(Duration::from_millis(500))
            .retry(aioduct::RetryConfig::default().max_retries(0))
            .timeout(Duration::from_secs(5))
            .$build()
            .unwrap()
    };
}

macro_rules! with_live_sibling {
    ($client:expr, $peer:expr, $get:ident, $post:ident) => {{
        let client = $client;
        let peer = $peer;
        let url = |path| format!("{}{path}", peer.url);
        let events = client
            .$get(&url("/events"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        let post = client
            .$post(&url("/retry"))
            .unwrap()
            .body("payload")
            .h2c_prior_knowledge()
            .send()
            .await;
        let response = post.expect("a stream refusal must leave the sibling connection eligible");
        assert_eq!(response.text().await.unwrap(), "payload");
        let twice = client
            .$post(&url("/always"))
            .unwrap()
            .body("again")
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap_err();
        assert!(
            is_peer_reset(&twice, h2::Reason::REFUSED_STREAM),
            "{twice:?}"
        );
        let upload = aioduct::body::StreamingBody::new(http_body_util::Full::new(
            Bytes::from_static(b"one-shot"),
        ));
        let once = client
            .$post(&url("/oneshot"))
            .unwrap()
            .body_stream(upload)
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap_err();
        assert!(is_peer_reset(&once, h2::Reason::REFUSED_STREAM), "{once:?}");
        let cancelled = client
            .$post(&url("/cancel"))
            .unwrap()
            .body("buffered")
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap_err();
        assert!(
            is_peer_reset(&cancelled, h2::Reason::CANCEL),
            "{cancelled:?}"
        );
        let next = client
            .$get(&url("/next"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert!(next.bytes().await.unwrap().is_empty());
        peer.assert_trace(&[
            (1, 1, "/events"),
            (1, 3, "/retry"),
            (1, 5, "/retry"),
            (1, 7, "/always"),
            (1, 9, "/always"),
            (1, 11, "/oneshot"),
            (1, 13, "/cancel"),
            (1, 15, "/next"),
        ]);
        assert_eq!(client.pool_stats().stale_reuse_retries, 0);
        peer.finish_events.notify_one();
        assert_eq!(events.text().await.unwrap(), "data: alive\n\n");
    }};
}

#[tokio::test]
async fn tokio_reuses_the_connection_with_a_live_sibling() {
    with_live_sibling!(
        client!(aioduct::TokioClient, build),
        Peer::start().await,
        get,
        post
    );
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_reuses_the_connection_with_a_live_sibling() {
    let peer = Peer::start().await;
    tokio::task::spawn_blocking(move || {
        smol::block_on(async {
            with_live_sibling!(client!(aioduct::SmolClient, build), peer, get, post);
        })
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_reuses_the_connection_with_a_live_sibling() {
    let peer = Peer::start().await;
    tokio::task::spawn_blocking(move || {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            with_live_sibling!(client!(aioduct::CompioClient, build), peer, get, post);
        })
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refusal_on_a_fresh_connection_can_replay_once() {
    let peer = Peer::start().await;
    let client = client!(aioduct::TokioClient, build);
    let response = client
        .post(&format!("{}/retry", peer.url))
        .unwrap()
        .h2c_prior_knowledge()
        .body("fresh")
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "fresh");
    // Without a live sibling, the unconfirmed exchange retires its generation.
    peer.assert_trace(&[(1, 1, "/retry"), (2, 1, "/retry")]);
}

async fn wait_for_queue(client: &aioduct::TokioClient, expected: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while client.pool_stats().waiters != expected {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("request did not enter FIFO");
}

#[tokio::test]
async fn a_refused_post_reenters_behind_an_existing_waiter() {
    let peer = Peer::start().await;
    let client = aioduct::TokioClient::builder()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(3)
        .pool_connection_wait_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let url = |path| format!("{}{path}", peer.url);
    let events = client
        .get(&url("/events"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    let hold = client
        .post(&url("/hold"))
        .unwrap()
        .h2c_prior_knowledge()
        .body("hold")
        .send()
        .await
        .unwrap();
    let gated = {
        let client = client.clone();
        let url = url("/gated");
        tokio::spawn(async move {
            client
                .post(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .body("gated")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        })
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while peer.trace.lock().unwrap().requests.len() < 3 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let ahead = {
        let client = client.clone();
        let url = url("/ahead");
        tokio::spawn(async move {
            client
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        })
    };
    wait_for_queue(&client, 1).await;
    peer.refuse.notify_one();
    wait_for_queue(&client, 2).await;
    assert_eq!(hold.text().await.unwrap(), "hold");
    assert!(ahead.await.unwrap().is_empty());
    assert_eq!(gated.await.unwrap(), "gated");
    peer.assert_trace(&[
        (1, 1, "/events"),
        (1, 3, "/hold"),
        (1, 5, "/gated"),
        (1, 7, "/ahead"),
        (1, 9, "/gated"),
    ]);
    peer.finish_events.notify_one();
    assert_eq!(events.text().await.unwrap(), "data: alive\n\n");
}

#[tokio::test]
async fn refusal_cannot_reopen_a_connection_after_goaway() {
    let peer = Peer::start().await;
    let client = aioduct::TokioClient::builder()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let events = client
        .get(&format!("{}/events", peer.url))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    let post = {
        let client = client.clone();
        let url = format!("{}/goaway", peer.url);
        tokio::spawn(async move {
            client
                .post(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .body("drain")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        })
    };
    wait_for_queue(&client, 1).await;
    peer.assert_trace(&[(1, 1, "/events"), (1, 3, "/goaway")]);
    peer.finish_events.notify_one();
    assert_eq!(events.text().await.unwrap(), "data: alive\n\n");
    assert_eq!(post.await.unwrap(), "drain");
    peer.assert_trace(&[(1, 1, "/events"), (1, 3, "/goaway"), (2, 1, "/goaway")]);
}

#[tokio::test]
async fn the_original_deadline_bounds_resigning_after_a_refusal() {
    use aioduct::{MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    let run = async |pooled: bool| {
        let peer = Peer::start().await;
        let (started, signing) = oneshot::channel();
        let (release, gate) = oneshot::channel();
        let second_sign = Mutex::new(Some((started, gate)));
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let config = MessageSignatureConfig::new("sig")
            .unwrap()
            .component(MessageSignatureComponent::path());
        let client = aioduct::TokioClient::builder()
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(3))
            .message_signature_async(config, move |base: MessageSignatureBase| {
                let retry = base
                    .as_str()
                    .lines()
                    .any(|line| line == r#""@path": /retry"#)
                    && count.fetch_add(1, Ordering::SeqCst) == 1;
                let gate = retry.then(|| second_sign.lock().unwrap().take().unwrap());
                async move {
                    if let Some((started, gate)) = gate {
                        started.send(()).unwrap();
                        gate.await.unwrap();
                        panic!("expired recovery polled the signer again");
                    }
                    Ok(b"signed".to_vec())
                }
            })
            .build()
            .unwrap();
        let events = if pooled {
            Some(
                client
                    .get(&format!("{}/events", peer.url))
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let budget = Duration::from_millis(120);
        let deadline = tokio::time::Instant::now() + budget;
        let post = client
            .post(&format!("{}/retry", peer.url))
            .unwrap()
            .h2c_prior_knowledge()
            .body("signed")
            .timeout(budget);
        let mut post = Box::pin(post.send());
        tokio::select! {
            signal = signing => signal.unwrap(),
            result = &mut post => panic!("POST finished before its second signature: {result:?}"),
        }
        tokio::time::sleep_until(deadline + Duration::from_millis(15)).await;
        release.send(()).unwrap();
        let error = post.await.unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Timeout
            ),
            "{error:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        if let Some(events) = events {
            peer.assert_trace(&[(1, 1, "/events"), (1, 3, "/retry")]);
            peer.finish_events.notify_one();
            assert_eq!(events.text().await.unwrap(), "data: alive\n\n");
        } else {
            peer.assert_trace(&[(1, 1, "/retry")]);
        }
    };
    tokio::join!(run(false), run(true));
}

#[cfg(all(feature = "blocking", feature = "rustls"))]
#[test]
fn blocking_client_reuses_a_live_connection() {
    use aioduct_test_server::tls::{crypto_provider, generate_self_signed};

    let cert = generate_self_signed(&["127.0.0.1"]);
    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let peer = server.block_on(Peer::with_transport("https", move |tcp| {
        acceptor.accept(tcp)
    }));
    let client = aioduct::TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let client = aioduct::BlockingTokioClient::new(client).unwrap();
    let events = client
        .get(&format!("{}/events", peer.url))
        .unwrap()
        .send()
        .unwrap();
    let post = client
        .post(&format!("{}/retry", peer.url))
        .unwrap()
        .body("blocking")
        .send()
        .unwrap();
    assert_eq!(post.version(), http::Version::HTTP_2);
    assert_eq!(post.text().unwrap(), "blocking");
    peer.finish_events.notify_one();
    assert_eq!(events.text().unwrap(), "data: alive\n\n");
    peer.assert_trace(&[(1, 1, "/events"), (1, 3, "/retry"), (1, 5, "/retry")]);
}

fn assert_request_timeout(error: impl Into<aioduct::AioductError>) {
    let error = error.into();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::Timeout
        ),
        "{error:?}"
    );
}

#[derive(Clone, Default)]
struct ReceivedGoaway(Arc<Notify>);

impl aioduct::Observer for ReceivedGoaway {
    type Context = ();
    type Observation = aioduct::NoopRequestObservation;
    type ConnectionObservation = Self;

    fn begin(
        &self,
        _: aioduct::RequestInfo<'_>,
        _: Option<()>,
    ) -> (aioduct::Interest, Self::Observation) {
        (aioduct::Interest::EMPTY, aioduct::NoopRequestObservation)
    }

    fn begin_connection(&self) -> (aioduct::Interest, Self) {
        (aioduct::Interest::CONNECTION_LIFECYCLE, self.clone())
    }
}

impl aioduct::ConnectionObservation for ReceivedGoaway {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        if let aioduct::ConnectionObservationEvent::Closed {
            error: Some(error), ..
        } = event
            && matches!(
                error.http_protocol(),
                Some(aioduct::HttpProtocolError::Http2GoAway {
                    origin: aioduct::PeerOrigin::Remote,
                    reason_code,
                    ..
                }) if *reason_code == u32::from(h2::Reason::INTERNAL_ERROR)
            )
        {
            self.0.notify_one();
        }
    }
}

macro_rules! goaway_deadline {
    ($peer:expr, $late:expr, $warm:expr, $ty:ty, $build:ident, $get:ident, $runtime:ty) => {{
        use aioduct::{MessageSignatureComponent, MessageSignatureConfig, RuntimeCompletion};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let peer = $peer;
        let late = $late;
        let warm = $warm;
        let received = ReceivedGoaway::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let config = MessageSignatureConfig::new("sig")
            .unwrap()
            .component(MessageSignatureComponent::path());
        let client = <$ty>::builder()
            .observer(received.clone())
            .message_signature(config, move |base: &[u8]| {
                if std::str::from_utf8(base)
                    .unwrap()
                    .lines()
                    .any(|l| l == r#""@path": /late-goaway"#)
                {
                    let previous = count.fetch_add(1, Ordering::SeqCst);
                    assert!(!late || previous == 0, "an expired GET was signed again");
                }
                Ok(b"signed".to_vec())
            })
            .retry(aioduct::RetryConfig::default().max_retries(0))
            .$build()
            .unwrap();
        if warm { client
            .$get(&format!("{}/warm", peer.url))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(); }
        let timeout = if late {
            Duration::from_millis(120)
        } else {
            Duration::from_secs(3)
        };
        let deadline = <$runtime as RuntimeCompletion>::now().saturating_add(timeout);
        let mut request = Box::pin(
            client
                .$get(&format!("{}/late-goaway", peer.url))
                .unwrap()
                .h2c_prior_knowledge()
                .timeout(timeout)
                .send(),
        );
        tokio::select! {
            () = peer.goaway_request.notified() => {},
            result = &mut request => panic!("GET ended before GOAWAY: {result:?}"),
        }
        peer.refuse.notify_one();
        // Keep the request parked until the independent client driver has
        // observed this exact remote GOAWAY. A server-side write is insufficient.
        let seen = received.0.notified();
        tokio::select! {
            () = seen => {},
            () = <$runtime as RuntimeCompletion>::sleep(Duration::from_secs(3)) => panic!("client driver never received remote GOAWAY"),
        }
        let mut expected = Vec::new();
        if warm { expected.push((1, 1, "/warm")); }
        expected.push((1, if warm { 3 } else { 1 }, "/late-goaway"));
        if late {
            <$runtime as RuntimeCompletion>::sleep_until(
                deadline.saturating_add(Duration::from_millis(15)),
            )
            .await;
            assert_request_timeout(request.await.unwrap_err());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(client.pool_stats().stale_reuse_retries, 0);
            peer.assert_trace(&expected);
        } else {
            request.await.unwrap().bytes().await.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(client.pool_stats().stale_reuse_retries, 1);
            expected.push((2, 1, "/late-goaway"));
            peer.assert_trace(&expected);
        }
    }};
}

#[tokio::test]
async fn tokio_goaway_replay_respects_the_original_deadline() {
    let one = async |warm: bool, late: bool| {
        goaway_deadline!(
            Peer::start().await,
            late,
            warm,
            aioduct::TokioClient,
            build,
            get,
            aioduct::runtime::TokioRuntime
        );
    };
    tokio::join!(
        one(false, false),
        one(false, true),
        one(true, false),
        one(true, true),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_goaway_replays_a_get_while_the_request_is_continuously_polled() {
    for path in ["/late-goaway", "/clean-goaway", "/tcp-eof"] {
        let peer = Peer::start().await;
        peer.refuse.notify_one();
        let client = client!(aioduct::TokioClient, build);
        let result = client
            .get(&format!("{}{path}", peer.url))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await;
        if path == "/tcp-eof" {
            assert!(
                result.is_err(),
                "a fresh TCP loss alone authorized a replay"
            );
            peer.assert_trace(&[(1, 1, path)]);
        } else {
            result
                .unwrap_or_else(|e| panic!("{path}: {e:?}"))
                .bytes()
                .await
                .unwrap();
            peer.assert_trace(&[(1, 1, path), (2, 1, path)]);
        }
    }
}

#[tokio::test]
async fn cold_goaway_first_byte_timeout_wakes_a_parked_replay_signer() {
    use aioduct::{MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let peer = Peer::start().await;
    let received = ReceivedGoaway::default();
    let signed = Arc::new(AtomicUsize::new(0));
    let calls = signed.clone();
    let client = aioduct::TokioClient::builder()
        .observer(received.clone())
        .message_signature_async(
            MessageSignatureConfig::new("sig")
                .unwrap()
                .component(MessageSignatureComponent::path()),
            move |_: MessageSignatureBase| {
                let retry = calls.fetch_add(1, Ordering::SeqCst) != 0;
                async move {
                    if retry {
                        std::future::pending::<()>().await;
                    }
                    Ok(vec![1])
                }
            },
        )
        .build()
        .unwrap();
    let downstream = http::Request::get("/late-goaway")
        .header(http::header::HOST, "downstream.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let mut send = Box::pin(
        client
            .forward(downstream)
            .upstream(&peer.url)
            .h2c()
            .first_byte_timeout(Duration::from_millis(100))
            .send(),
    );
    tokio::select! {
        () = peer.goaway_request.notified() => {},
        result = &mut send => panic!("GET ended before GOAWAY: {result:?}"),
    }
    peer.refuse.notify_one();
    tokio::time::timeout(Duration::from_secs(3), received.0.notified())
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), send)
        .await
        .expect("parked signer was never woken by the first-byte deadline")
        .unwrap_err();
    assert!(
        matches!(error, aioduct::AioductError::ReadTimeout),
        "{error:?}"
    );
    assert_eq!(signed.load(Ordering::SeqCst), 2);
    peer.assert_trace(&[(1, 1, "/late-goaway")]);
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_goaway_replay_respects_the_original_deadline() {
    let one = async |warm: bool, late: bool| {
        let peer = Peer::start().await;
        tokio::task::spawn_blocking(move || {
            smol::block_on(async {
                goaway_deadline!(
                    peer,
                    late,
                    warm,
                    aioduct::SmolClient,
                    build,
                    get,
                    aioduct::runtime::SmolRuntime
                );
            })
        })
        .await
        .unwrap();
    };
    tokio::join!(
        one(false, false),
        one(false, true),
        one(true, false),
        one(true, true),
    );
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_goaway_replay_respects_the_original_deadline() {
    let one = async |warm: bool, late: bool| {
        let peer = Peer::start().await;
        tokio::task::spawn_blocking(move || {
            compio_runtime::Runtime::new().unwrap().block_on(async {
                goaway_deadline!(
                    peer,
                    late,
                    warm,
                    aioduct::CompioClient,
                    build,
                    get,
                    aioduct::runtime::CompioRuntime
                );
            })
        })
        .await
        .unwrap();
    };
    tokio::join!(
        one(false, false),
        one(false, true),
        one(true, false),
        one(true, true),
    );
}

#[tokio::test]
async fn received_post_is_not_sent_again_after_connection_wide_goaway() {
    for warm in [false, true] {
        let peer = Peer::start().await;
        let client = client!(aioduct::TokioClient, build);
        let get = |path| {
            client
                .get(&format!("{}{path}", peer.url))
                .unwrap()
                .h2c_prior_knowledge()
                .send()
        };
        if warm {
            get("/warm").await.unwrap().bytes().await.unwrap();
        }
        let result = client
            .post(&format!("{}/accepted-post", peer.url))
            .unwrap()
            .body("buffered POST")
            .h2c_prior_knowledge()
            .send()
            .await;
        assert!(
            result.is_err(),
            "a POST accepted before GOAWAY cannot be replayed"
        );
        get("/next").await.unwrap().bytes().await.unwrap();
        if warm {
            peer.assert_trace(&[(1, 1, "/warm"), (1, 3, "/accepted-post"), (2, 1, "/next")]);
        } else {
            peer.assert_trace(&[(1, 1, "/accepted-post"), (2, 1, "/next")]);
        }
    }
}

#[tokio::test]
async fn unprocessed_post_is_replayed_after_goaway_with_lower_last_stream_id() {
    for warm in [false, true] {
        let peer = Peer::start().await;
        peer.refuse.notify_one();
        let client = client!(aioduct::TokioClient, build);
        if warm {
            client
                .get(&format!("{}/warm", peer.url))
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
        }
        let response = client
            .post(&format!("{}/clean-goaway", peer.url))
            .unwrap()
            .body("replayed POST")
            .h2c_prior_knowledge()
            .send()
            .await
            .expect("RFC 9113 §6.8 GOAWAY with stream_id > last_stream_id must replay POST");
        assert_eq!(response.text().await.unwrap(), "replayed POST");
        assert_eq!(client.pool_stats().stale_reuse_retries, 0);
        if warm {
            peer.assert_trace(&[
                (1, 1, "/warm"),
                (1, 3, "/clean-goaway"),
                (2, 1, "/clean-goaway"),
            ]);
        } else {
            peer.assert_trace(&[(1, 1, "/clean-goaway"), (2, 1, "/clean-goaway")]);
        }
    }
}
