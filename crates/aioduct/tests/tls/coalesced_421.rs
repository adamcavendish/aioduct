use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::runtime::tokio_rt::{TcpConnector, TokioRuntime};
use aioduct::{
    ConnectorSend, EngineMode, HttpEngine, HttpEngineBuilder, NoopObserver, RetryConfig,
    RetryDecision, RetryOutcome, RuntimeCompletion, RuntimePoll, SendMode,
};
use bytes::Bytes;
use http::{StatusCode, Version};
use http_body_util::{BodyExt, Full};

mod digest;
#[cfg(feature = "http3")]
mod quic;

const A: &str = "a.pool.test";
const B: &str = "b.pool.test";

#[derive(Debug)]
struct Seen {
    connection: usize,
    host: String,
    body: Bytes,
    status: StatusCode,
}

type Trace = Arc<Mutex<Vec<Seen>>>;

struct Peer {
    version: Version,
    addr: SocketAddr,
    root: aioduct::tls::Certificate,
    trace: Trace,
    release: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Peer {
    fn builder_mode<R: RuntimeCompletion, C: Default, M: EngineMode<R, C, NoopObserver>>(
        &self,
    ) -> HttpEngineBuilder<R, C, NoopObserver, M> {
        let addr = self.addr;
        let builder = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(aioduct::tls::RustlsConnector::with_extra_roots(
                std::slice::from_ref(&self.root),
            ))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) })
            .timeout(Duration::from_secs(5));
        #[cfg(feature = "http3")]
        if self.version == Version::HTTP_3 {
            return builder.http3(aioduct::Http3Mode::Strict);
        }
        builder
    }

    fn builder<R: RuntimePoll, C: ConnectorSend + Default>(&self) -> HttpEngineBuilder<R, C> {
        self.builder_mode::<R, C, SendMode>()
    }

    fn url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.addr.port())
    }

    fn requests(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.trace.lock().unwrap())
    }
}

fn reply(
    trace: &Trace,
    id: usize,
    sni: &str,
    uri: &http::Uri,
    body: Bytes,
    nonempty: bool,
) -> http::Response<Bytes> {
    let host = uri.host().unwrap();
    let advertisement = uri.path().strip_prefix("/advertise/");
    // IP-literal clients omit SNI. The peer also serves the IPs in its certificate.
    let serves_host = sni == host
        || (sni.is_empty()
            && host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok());
    let status = if (serves_host && uri.path() != "/reject") || advertisement.is_some() {
        StatusCode::OK
    } else {
        StatusCode::MISDIRECTED_REQUEST
    };
    trace.lock().unwrap().push(Seen {
        connection: id,
        host: host.to_string(),
        body,
        status,
    });
    let mut response = http::Response::builder().status(status);
    if let Some(service) = advertisement {
        response = response.header(
            http::header::ALT_SVC,
            format!("h3=\"{service}:{}\"; ma=600", uri.port_u16().unwrap()),
        );
    }
    if uri.path() == "/discover-on-421" && status == StatusCode::MISDIRECTED_REQUEST {
        response = response.header(http::header::ALT_SVC, "h3=\"edge.pool.test:443\"");
    }
    if uri.path() == "/backoff" {
        response = response.header(http::header::RETRY_AFTER, "30");
    }
    let body = if nonempty && status == StatusCode::MISDIRECTED_REQUEST {
        Bytes::from_static(b"wrong connection")
    } else {
        Bytes::new()
    };
    response.body(body).unwrap()
}

fn tls(alpn: &[u8]) -> (rustls::ServerConfig, aioduct::tls::Certificate) {
    static CERT: std::sync::OnceLock<aioduct_test_server::tls::TlsCert> =
        std::sync::OnceLock::new();
    let cert = CERT.get_or_init(|| {
        aioduct_test_server::tls::install_crypto_provider();
        aioduct_test_server::tls::generate_self_signed(&[
            A,
            B,
            "*.churn.pool.test",
            "127.0.0.1",
            "::ffff:127.0.0.1",
        ])
    });
    let root = aioduct::tls::Certificate::from_der(cert.cert_der.to_vec());
    let mut config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .unwrap();
    config.alpn_protocols = vec![alpn.to_vec()];
    (config, root)
}

async fn h2_peer(nonempty: bool) -> Peer {
    h2_peer_responding(move |seen, id, sni, parts, body| {
        reply(seen, id, sni, &parts.uri, body, nonempty)
    })
    .await
}

async fn h2_peer_responding(
    respond: impl Fn(&Trace, usize, &str, &http::request::Parts, Bytes) -> http::Response<Bytes>
    + Send
    + Sync
    + 'static,
) -> Peer {
    let respond = Arc::new(respond);
    let (config, root) = tls(b"h2");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let trace = Trace::default();
    let seen = trace.clone();
    let (release, released) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        for id in 1..=usize::MAX {
            let (tcp, _) = listener.accept().await.unwrap();
            let respond = respond.clone();
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            let released = released.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let sni = tls.get_ref().1.server_name().unwrap().to_string();
                let service =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let respond = respond.clone();
                        let seen = seen.clone();
                        let sni = sni.clone();
                        let mut released = released.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let response = respond(&seen, id, &sni, &parts, body);
                            if parts.uri.path() == "/pending-headers"
                                && response.status() == StatusCode::OK
                            {
                                let _ = released.wait_for(|open| *open).await;
                            }
                            let hold = parts.uri.path() == "/hold"
                                || (parts.uri.path() == "/withhold"
                                    && response.status() == StatusCode::MISDIRECTED_REQUEST);
                            Ok::<_, Infallible>(response.map(|data| {
                                if hold {
                                    http_body_util::StreamBody::new(
                                        futures_util::stream::pending::<
                                            Result<http_body::Frame<Bytes>, Infallible>,
                                        >(),
                                    )
                                    .boxed_unsync()
                                } else if parts.uri.path() == "/gated" {
                                    http_body_util::StreamBody::new(futures_util::stream::once(
                                        async move {
                                            let _ = released.wait_for(|open| *open).await;
                                            Ok(http_body::Frame::data(Bytes::from_static(b"done")))
                                        },
                                    ))
                                    .boxed_unsync()
                                } else {
                                    Full::new(data).boxed_unsync()
                                }
                            }))
                        }
                    });
                let _ = hyper::server::conn::http2::Builder::new(aioduct_test_server::TokioExec)
                    .serve_connection(aioduct_test_server::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Peer {
        version: Version::HTTP_2,
        addr,
        root,
        trace,
        release,
        task,
    }
}

async fn get<R: RuntimeCompletion, C, M: EngineMode<R, C, NoopObserver>>(
    peer: &Peer,
    client: &HttpEngine<R, C, NoopObserver, M>,
    host: &str,
    path: &str,
) -> StatusCode {
    let resp = client
        .get(&peer.url(host, path))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.version(), peer.version);
    let status = resp.status();
    resp.bytes().await.unwrap();
    status
}

fn retry() -> RetryConfig {
    RetryConfig::default()
        .max_retries(3)
        .initial_backoff(Duration::ZERO)
}

fn retry_421() -> RetryConfig {
    retry().classify(|ctx| match ctx.outcome() {
        RetryOutcome::Status(StatusCode::MISDIRECTED_REQUEST) => RetryDecision::Retry,
        _ => RetryDecision::UseDefault,
    })
}

async fn assert_alias_occupancy(peer: &Peer, path: &str, physical_limit: usize) {
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(physical_limit)
        .pool_max_in_flight_requests_per_connection(3)
        .retry(RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let send = |host| client.get(&peer.url(host, path)).unwrap().send();
    let owner = send(A).await.unwrap();
    let alias = send(B).await.unwrap();
    assert_eq!(owner.status(), StatusCode::OK);
    assert_eq!(alias.status(), StatusCode::MISDIRECTED_REQUEST);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);

    let stats = client.pool_stats();
    assert_eq!((stats.connections, stats.in_flight_requests), (1, 2));
    assert_eq!(stats.hosts.len(), 1);
    let row = &stats.hosts[0];
    assert_eq!(row.authority, format!("{A}:{}", peer.addr.port()));
    assert_eq!(
        (
            row.connections,
            row.in_flight_requests,
            row.reusable_connections
        ),
        (1, 2, 1)
    );
    peer.release.send(true).unwrap();
    owner.bytes().await.unwrap();
    alias.bytes().await.unwrap();
}

#[tokio::test]
async fn h2_alias_exchange_counts_on_the_physical_owner() {
    assert_alias_occupancy(&h2_peer(false).await, "/gated", 1).await;
}

//= references/rfc/rfc9113.txt#section-9.1.1
//# A server that does not wish clients to reuse connections can indicate
//# that it is not authoritative for a request by sending a 421
//# (Misdirected Request) status code in response to the request (see
//# Section 15.5.20 of [HTTP]).
//
//= references/rfc/rfc9110.txt#section-15.5.20
//# A client that receives a 421 (Misdirected Request) response MAY retry
//# the request, whether or not the request method is idempotent, over a
//# different connection, such as a fresh connection specific to the
//# target resource's origin, or via an alternative service [ALTSVC].
async fn recovery<R: RuntimeCompletion, C: Default, M: EngineMode<R, C, NoopObserver>>(
    peer: &Peer,
    capped: bool,
) {
    let builder = peer.builder_mode::<R, C, M>();
    let builder = if capped {
        builder
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(8)
    } else {
        builder
    };
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = builder
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    let ok = StatusCode::OK;
    assert_eq!(get(peer, &client, A, "/warm").await, ok);
    let response = client
        .post(&peer.url(B, "/upload"))
        .unwrap()
        .body("buffered post")
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), peer.version);
    assert_eq!(response.status(), ok);
    response.bytes().await.unwrap();
    assert_eq!(get(peer, &client, B, "/again").await, ok);
    assert_eq!(get(peer, &client, A, "/again").await, ok);
    let wire = peer.requests();
    assert_eq!(wire.len(), 5, "{wire:?}");
    assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_eq!(wire[1].host, B);
    assert_ne!(wire[1].connection, wire[2].connection);
    assert_eq!(wire[2].connection, wire[3].connection);
    assert_eq!(wire[4].connection, wire[0].connection);
    assert_eq!(wire[1].body, "buffered post");
    assert_eq!(wire[2].body, "buffered post");
    assert_eq!(
        budget.available(),
        0,
        "the submitted retry spends its token"
    );
}

#[tokio::test]
async fn tokio_h2_recovers_on_a_different_connection() {
    recovery::<TokioRuntime, TcpConnector, SendMode>(&h2_peer(false).await, true).await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_h2_recovers_on_a_different_connection() {
    let peer = h2_peer(false).await;
    tokio::task::spawn_blocking(move || {
        smol::block_on(recovery::<
            aioduct::runtime::SmolRuntime,
            aioduct::runtime::smol_rt::TcpConnector,
            SendMode,
        >(&peer, false))
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
async fn run_compio_off_tokio(f: impl FnOnce() + Send + 'static) {
    let handle = std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "Compio coalescing test must run outside any ambient Tokio runtime"
        );
        f();
    });
    tokio::task::spawn_blocking(move || {
        if let Err(payload) = handle.join() {
            std::panic::resume_unwind(payload);
        }
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h2_recovers_on_a_different_connection() {
    let peer = h2_peer(false).await;
    run_compio_off_tokio(move || {
        aioduct::runtime::CompioRuntime::block_on(recovery::<
            aioduct::runtime::CompioRuntime,
            aioduct::runtime::compio_rt::TcpConnector,
            aioduct::LocalMode,
        >(&peer, true))
        .unwrap();
    })
    .await;
}

//= references/rfc/rfc9110.txt#section-15.5.20
//# A client that receives a 421 (Misdirected Request) response MAY retry
//# the request, whether or not the request method is idempotent, over a
//# different connection, such as a fresh connection specific to the
//# target resource's origin, or via an alternative service [ALTSVC].
async fn one_shot(peer: &Peer) {
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry_421())
        .build()
        .unwrap();
    get(peer, &client, A, "/warm").await;
    let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(b"one-shot")));
    let response = client
        .post(&peer.url(B, "/stream"))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(response.bytes().await.unwrap(), "wrong connection");
    assert_eq!(get(peer, &client, B, "/again").await, StatusCode::OK);
    assert_eq!(get(peer, &client, A, "/again").await, StatusCode::OK);
    let seen = peer.requests();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert_eq!(seen[0].connection, seen[1].connection);
    assert_eq!(seen[1].body, "one-shot");
    assert_ne!(seen[1].connection, seen[2].connection);
    assert_eq!(seen[0].connection, seen[3].connection);
}

#[tokio::test]
async fn one_shot_h2_returns_421_and_excludes_the_alias() {
    one_shot(&h2_peer(true).await).await;
}

#[tokio::test]
async fn declining_retry_still_records_the_pair() {
    let peer = h2_peer(false).await;
    for policy in [
        None,
        Some(retry().classify(|_| RetryDecision::DoNotRetry)),
        Some(retry().budget(aioduct::RetryBudget::new(0, 0))),
        Some(retry().retry_on_status(false)),
    ] {
        let mut builder = peer.builder::<TokioRuntime, TcpConnector>();
        if let Some(config) = policy {
            builder = builder.retry(config);
        }
        let client = builder.build().unwrap();
        get(&peer, &client, A, "/warm").await;
        assert_eq!(
            get(&peer, &client, B, "/first").await,
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(get(&peer, &client, B, "/again").await, StatusCode::OK);
        let wire = peer.requests();
        assert_eq!(wire.len(), 3);
        assert_ne!(wire[1].connection, wire[2].connection);
    }
}

#[tokio::test]
async fn classifier_cannot_retry_a_second_421() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry_421())
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    assert_eq!(
        get(&peer, &client, B, "/reject").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_ne!(wire[1].connection, wire[2].connection);
}

async fn cancel_after_submission(peer: Peer) {
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let mut request = Box::pin(client.get(&peer.url(B, "/pending-headers")).unwrap().send());
    tokio::select! {
        result = &mut request => panic!("peer withheld the final response: {result:?}"),
        () = async {
            while peer.trace.lock().unwrap().len() < 3 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        } => {}
    }
    drop(request);
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(wire[2].status, StatusCode::OK);
    assert_ne!(wire[1].connection, wire[2].connection);
    assert_eq!(
        budget.available(),
        0,
        "the peer received the replacement request"
    );
}

#[tokio::test]
async fn cancelling_a_submitted_h2_421_retry_spends_the_token() {
    cancel_after_submission(h2_peer(false).await).await;
}

async fn refund_while_signing(peer: Peer, cancel: bool) {
    use aioduct::{MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let signing = Arc::new(tokio::sync::Notify::new());
    let entered = signing.clone();
    let budget = aioduct::RetryBudget::new(1, 0);
    let config = MessageSignatureConfig::new("sig")
        .unwrap()
        .component(MessageSignatureComponent::path());
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .message_signature_async(config, move |base: MessageSignatureBase| {
            let park = base
                .as_str()
                .lines()
                .any(|line| line == r#""@path": /signed"#)
                && count.fetch_add(1, Ordering::SeqCst) == 1;
            let entered = entered.clone();
            async move {
                if park {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(b"signed".to_vec())
            }
        })
        .build()
        .unwrap();
    assert_eq!(get(&peer, &client, A, "/warm").await, StatusCode::OK);
    let timeout = if cancel {
        Duration::from_secs(5)
    } else {
        Duration::from_millis(150)
    };
    let mut request = Box::pin(
        client
            .get(&peer.url(B, "/signed"))
            .unwrap()
            .timeout(timeout)
            .send(),
    );
    tokio::select! {
        () = signing.notified() => {},
        result = &mut request => panic!("retry ended before signing: {result:?}"),
    }
    assert_eq!(
        budget.available(),
        0,
        "the parked retry owns the only token"
    );
    if cancel {
        drop(request);
    } else {
        let error = request.await.unwrap_err();
        let check = error.inner().unwrap_or(&error);
        assert!(matches!(check, aioduct::AioductError::Timeout));
    }
    assert_eq!(budget.available(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2, "{wire:?}");
    assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(wire[0].connection, wire[1].connection);
}

#[tokio::test]
async fn h2_refunds_an_unsent_421_retry_during_signing() {
    for cancel in [false, true] {
        refund_while_signing(h2_peer(false).await, cancel).await;
    }
}

#[tokio::test]
async fn retry_after_is_bounded_by_the_original_deadline() {
    let peer = h2_peer(false).await;
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let sending = client
        .get(&peer.url(B, "/backoff"))
        .unwrap()
        .timeout(Duration::from_millis(80))
        .send();
    let error = tokio::time::timeout(Duration::from_secs(3), sending)
        .await
        .unwrap()
        .unwrap_err();
    let check = error.inner().unwrap_or(&error);
    assert!(matches!(check, aioduct::AioductError::Timeout));
    assert_eq!(peer.requests().len(), 2);
    assert_eq!(
        budget.available(),
        1,
        "an undispatched retry must refund its token"
    );
}

#[tokio::test]
async fn ready_h2_rejection_body_preserves_the_owner_connection() {
    recovery::<TokioRuntime, TcpConnector, SendMode>(&h2_peer(true).await, true).await;
}

#[tokio::test]
async fn unfinished_421_body_does_not_block_retry() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry())
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    assert_eq!(get(&peer, &client, B, "/withhold").await, StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_ne!(wire[1].connection, wire[2].connection);
}

#[tokio::test]
async fn recovery_waits_at_the_target_cap_until_its_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let peer = h2_peer(false).await;
    let classified_errors = Arc::new(AtomicUsize::new(0));
    let counter = classified_errors.clone();
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .pool_max_waiters(1)
        .retry(
            retry()
                .budget(budget.clone())
                .initial_backoff(Duration::from_millis(100))
                .classify(move |ctx| {
                    if matches!(ctx.outcome(), RetryOutcome::Error(_)) {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    RetryDecision::UseDefault
                }),
        )
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), StatusCode::OK);
    get(&peer, &client, A, "/warm").await;
    let timeout = Duration::from_millis(300);
    let mut recovery = Box::pin(
        client
            .get(&peer.url(B, "/blocked"))
            .unwrap()
            .timeout(timeout)
            .send(),
    );
    assert!(futures_util::poll!(&mut recovery).is_pending());
    let original_end = tokio::time::Instant::now() + timeout;
    tokio::select! {
        result = &mut recovery => panic!("recovery ended before queuing: {result:?}"),
        () = async {
            loop {
                if client.pool_stats().waiters == 1 && peer.trace.lock().unwrap().last()
                    .is_some_and(|r| r.status == StatusCode::MISDIRECTED_REQUEST) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        } => {}
    }
    assert_eq!(budget.available(), 0);
    // The backoff consumes part of the original second. A fresh one-second
    // timeout at FIFO registration would still hold the only ticket here.
    tokio::time::sleep_until(original_end).await;
    let mut next = Box::pin(client.get(&peer.url(B, "/next")).unwrap().send());
    assert!(futures_util::poll!(&mut next).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    let error = recovery.await.unwrap_err();
    let check = error.inner().unwrap_or(&error);
    assert!(matches!(check, aioduct::AioductError::Timeout));
    assert_eq!(budget.available(), 1);
    assert_eq!(classified_errors.load(Ordering::Relaxed), 0);
    assert_eq!(client.pool_stats().waiters, 1);
    drop(next);
    assert_eq!(get(&peer, &client, A, "/again").await, StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 4, "{wire:?}");
    assert_ne!(wire[0].connection, wire[1].connection);
    assert_eq!(wire[2].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(wire[1].connection, wire[2].connection);
    assert_eq!(wire[1].connection, wire[3].connection);
    drop(held);
}

async fn verify_tls_policy(peer: &Peer) {
    let managed = aioduct::tls::RustlsConnector::with_extra_roots(std::slice::from_ref(&peer.root));
    let opaque = aioduct::tls::RustlsConnector::new(managed.config().clone());
    let mut mutated = managed.clone();
    mutated.config_mut().enable_sni = true;
    for tls in [opaque, mutated] {
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .tls(tls)
            .build()
            .unwrap();
        get(peer, &client, A, "/warm").await;
        assert_eq!(get(peer, &client, B, "/separate").await, StatusCode::OK);
        assert_eq!(get(peer, &client, A, "/again").await, StatusCode::OK);
        let wire = peer.requests();
        assert_ne!(wire[0].connection, wire[1].connection);
        assert_eq!(wire[0].connection, wire[2].connection);
    }
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .build()
        .unwrap();
    get(peer, &client, A, "/warm").await;
    let error = client
        .get(&peer.url("absent.pool.test", "/invalid"))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(!error.is_timeout());
    assert_eq!(get(peer, &client, A, "/again").await, StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);
}

#[tokio::test]
async fn h2_checks_the_target_certificate_and_verifier() {
    verify_tls_policy(&h2_peer(false).await).await;
}

#[tokio::test]
async fn exact_origin_421_is_returned_by_the_default_classifier() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry())
        .build()
        .unwrap();
    assert_eq!(
        get(&peer, &client, A, "/reject").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(get(&peer, &client, A, "/again").await, StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovering_request_remembers_its_connection_after_other_requests_evict_the_pair() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let other = client.clone();
    let port = peer.addr.port();
    let policy = retry().classify(move |ctx| {
        if matches!(
            ctx.outcome(),
            RetryOutcome::Status(StatusCode::MISDIRECTED_REQUEST)
        ) {
            // Run independent requests after final 421 headers, before authorizing
            // the retry. This makes eviction deterministic with real pool entries.
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    use futures_util::StreamExt as _;
                    futures_util::stream::iter(0..256)
                        .for_each_concurrent(32, |n| {
                            let other = other.clone();
                            async move {
                                let url = format!("https://{n}.churn.pool.test:{port}/churn");
                                let response = other.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
                                response.bytes().await.unwrap();
                            }
                        })
                        .await;
                })
            });
        }
        RetryDecision::UseDefault
    });
    let response = client
        .get(&peer.url(B, "/recover"))
        .unwrap()
        .retry(policy)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    let wire = peer.requests();
    assert_eq!(wire.len(), 259);
    let owner = wire[0].connection;
    assert!(wire[..258].iter().all(|r| r.connection == owner));
    assert_ne!(wire[258].connection, owner);
    assert_eq!(wire[258].host, B);
}

#[tokio::test]
async fn alias_checkout_respects_an_older_waiter_for_its_target() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .pool_max_waiters(1)
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut older = Box::pin(client.get(&peer.url(B, "/older")).unwrap().send());
    assert!(futures_util::poll!(&mut older).is_pending());
    get(&peer, &client, A, "/warm").await;
    let error = client
        .get(&peer.url(B, "/younger"))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        error.pool_limit_kind(),
        Some(aioduct::PoolLimitKind::MaxWaiters)
    );
    drop(older);
    assert_eq!(
        get(&peer, &client, B, "/after-cancel").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[1].connection, wire[2].connection);
    drop(held);
}

async fn queued_alias_on_release<
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
>(
    peer: &Peer,
    expire_alias: bool,
) {
    use futures_util::FutureExt;

    let client = peer
        .builder_mode::<R, C, M>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held_b = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let held_a = client
        .get(&peer.url(A, "/gated"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let older = client.get(&peer.url(B, "/older")).unwrap();
    let alias_timeout = Duration::from_millis(120);
    let older = if expire_alias {
        older.timeout(alias_timeout)
    } else {
        older
    };
    let mut older_b = Box::pin(older.send());
    let mut younger_a = Box::pin(client.get(&peer.url(A, "/younger")).unwrap().send());
    let start = std::time::Instant::now();
    // Use a distinct no-op waker. B's own timer must not poll the parked A request.
    assert!((&mut older_b).now_or_never().is_none());
    assert!(futures_util::poll!(&mut younger_a).is_pending());
    assert_eq!(client.pool_stats().waiters, 2);
    peer.release.send(true).unwrap();
    assert_eq!(held_a.bytes().await.unwrap(), "done");
    if expire_alias {
        assert!(futures_util::poll!(&mut younger_a).is_pending());
        assert!(
            start.elapsed() < alias_timeout,
            "A must park before B expires"
        );
        let response = younger_a
            .await
            .expect("expired alias must wake the parked owner");
        assert_eq!(response.status(), StatusCode::OK);
        response.bytes().await.unwrap();
        assert_eq!(client.pool_stats().waiters, 0);
        let older_error = older_b.await.unwrap_err();
        assert!(matches!(
            older_error.inner().unwrap_or(&older_error),
            aioduct::AioductError::Timeout
        ));
        let wire = peer.requests();
        assert_eq!(wire.len(), 3, "{wire:?}");
        assert_eq!((&*wire[0].host, &*wire[1].host, &*wire[2].host), (B, A, A));
        assert_ne!(wire[0].connection, wire[1].connection);
        assert_eq!(wire[1].connection, wire[2].connection);
        return;
    }
    // Poll the owner first after release. The earlier B ticket owns the handoff.
    let (younger, older) = futures_util::join!(younger_a, older_b);
    assert_eq!(older.unwrap().status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(younger.unwrap().status(), StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 4, "{wire:?}");
    assert_eq!((&*wire[2].host, &*wire[3].host), (B, A));
    assert_eq!(wire[1].connection, wire[2].connection);
    assert_eq!(wire[1].connection, wire[3].connection);
    assert_ne!(wire[0].connection, wire[1].connection);
    drop(held_b);
}

#[tokio::test]
async fn tokio_h2_wakes_older_alias_on_owner_release() {
    queued_alias_on_release::<TokioRuntime, TcpConnector, SendMode>(&h2_peer(false).await, false)
        .await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_h2_wakes_older_alias_on_owner_release() {
    let peer = h2_peer(false).await;
    tokio::task::spawn_blocking(move || {
        smol::block_on(queued_alias_on_release::<
            aioduct::runtime::SmolRuntime,
            aioduct::runtime::smol_rt::TcpConnector,
            SendMode,
        >(&peer, false))
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h2_wakes_older_alias_on_owner_release() {
    let peer = h2_peer(false).await;
    run_compio_off_tokio(move || {
        aioduct::runtime::CompioRuntime::block_on(queued_alias_on_release::<
            aioduct::runtime::CompioRuntime,
            aioduct::runtime::compio_rt::TcpConnector,
            aioduct::LocalMode,
        >(&peer, false))
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn tokio_h2_expired_alias_wakes_parked_owner() {
    queued_alias_on_release::<TokioRuntime, TcpConnector, SendMode>(&h2_peer(false).await, true)
        .await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_h2_expired_alias_wakes_parked_owner() {
    let peer = h2_peer(false).await;
    tokio::task::spawn_blocking(move || {
        smol::block_on(queued_alias_on_release::<
            aioduct::runtime::SmolRuntime,
            aioduct::runtime::smol_rt::TcpConnector,
            SendMode,
        >(&peer, true))
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h2_expired_alias_wakes_parked_owner() {
    let peer = h2_peer(false).await;
    run_compio_off_tokio(move || {
        aioduct::runtime::CompioRuntime::block_on(queued_alias_on_release::<
            aioduct::runtime::CompioRuntime,
            aioduct::runtime::compio_rt::TcpConnector,
            aioduct::LocalMode,
        >(&peer, true))
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_421_revokes_another_unclaimed_alias_without_losing_its_place() {
    let peer = h2_peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(3)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let mut held = Vec::new();
    for path in ["/hold", "/hold", "/gated"] {
        held.push(
            client
                .get(&peer.url(B, path))
                .unwrap()
                .send()
                .await
                .unwrap(),
        );
    }
    let mut first = Box::pin(client.get(&peer.url(B, "/first")).unwrap().send());
    let mut second = Box::pin(client.get(&peer.url(B, "/second")).unwrap().send());
    let mut younger = Box::pin(client.get(&peer.url(B, "/hold")).unwrap().send());
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut younger).is_pending());
    let owner = client
        .get(&peer.url(A, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    // Resolve both older tickets after publication. Each now has a spare A
    // slot assigned. Only the first reaches the wire before the 421 arrives.
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(
        first.await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut younger).is_pending());
    // Another origin can use the returned, unopened A reservation.
    assert_eq!(
        get(&peer, &client, "c.churn.pool.test", "/other").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    peer.release.send(true).unwrap();
    assert_eq!(held.pop().unwrap().bytes().await.unwrap(), "done");
    let (late, early) = futures_util::join!(younger, second);
    assert_eq!(early.unwrap().status(), StatusCode::OK);
    assert_eq!(late.unwrap().status(), StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 8, "{wire:?}");
    let b = wire[0].connection;
    let a = wire[3].connection;
    assert_ne!(a, b);
    assert_eq!(
        wire.iter().map(|r| r.connection).collect::<Vec<_>>(),
        [b, b, b, a, a, a, b, b]
    );
    drop(owner);
}

#[tokio::test]
async fn a_single_origin_handoff_starts_no_optional_dns() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let peer = h2_peer(false).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = calls.clone();
    let addr = peer.addr;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(move |_: aioduct::ResolveRequest| {
            let first = resolver.fetch_add(1, Ordering::Relaxed) == 0;
            async move {
                if first {
                    Ok(vec![addr])
                } else {
                    std::future::pending().await
                }
            }
        })
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/gated"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut queued = Box::pin(client.get(&peer.url(B, "/after")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    peer.release.send(true).unwrap();
    assert_eq!(held.bytes().await.unwrap(), "done");
    assert_eq!(queued.await.unwrap().status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);
}

// Gate B's DNS independently of the response bodies. A always resolves immediately.
fn pause_b_dns_after(
    addr: SocketAddr,
    ready_lookups: usize,
) -> (
    impl aioduct::Resolve,
    tokio::sync::watch::Receiver<usize>,
    tokio::sync::watch::Sender<bool>,
) {
    let (starts, observed) = tokio::sync::watch::channel(0);
    let (release, gate) = tokio::sync::watch::channel(false);
    let resolver = move |request: aioduct::ResolveRequest| {
        if request.host == B {
            starts.send_modify(|count| *count += 1);
        }
        let delay = request.host == B && *starts.borrow() > ready_lookups;
        let mut gate = gate.clone();
        async move {
            if delay {
                gate.wait_for(|open| *open).await.unwrap();
            }
            Ok(vec![addr])
        }
    };
    (resolver, observed, release)
}

async fn zero_wait_alias<R: RuntimeCompletion, C: Default, M: EngineMode<R, C, NoopObserver>>(
    peer: &Peer,
) {
    let (resolver, starts, dns) = pause_b_dns_after(peer.addr, 1);
    let client = peer
        .builder_mode::<R, C, M>()
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::ZERO)
        .pool_max_in_flight_requests_per_connection(2)
        .retry(RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    // B has exhausted its own connection. A has one spare exchange and a
    // certificate for B, but B's DNS result is needed to verify the route.
    let mut held = Vec::new();
    for host in [B, B, A] {
        let response = client
            .get(&peer.url(host, "/hold"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(
            (response.status(), response.version()),
            (StatusCode::OK, peer.version)
        );
        held.push(response);
    }
    let mut blocked = Box::pin(client.get(&peer.url(B, "/blocked")).unwrap().send());
    let result = futures_util::poll!(&mut blocked);
    assert_eq!(*starts.borrow(), 2);
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (2, 3, 0)
    );
    assert_eq!(peer.trace.lock().unwrap().len(), 3);
    let std::task::Poll::Ready(Err(error)) = result else {
        panic!("zero wait at capacity must complete while alias DNS is pending");
    };
    assert_eq!(
        (error.pool_limit_kind(), error.pool_limit_value()),
        (Some(aioduct::PoolLimitKind::MaxConnectionsPerKey), Some(1))
    );

    dns.send(true).unwrap();
    assert_eq!(
        get(peer, &client, B, "/alias").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(*starts.borrow(), 3);
    let wire = peer.requests();
    assert_eq!(
        wire.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(),
        [B, B, A, B]
    );
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_ne!(wire[1].connection, wire[2].connection);
    assert_eq!(wire[2].connection, wire[3].connection);
}

#[tokio::test]
async fn tokio_h2_zero_wait_alias_dns() {
    zero_wait_alias::<TokioRuntime, TcpConnector, SendMode>(&h2_peer(false).await).await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_h2_zero_wait_alias_dns() {
    let peer = h2_peer(false).await;
    tokio::task::spawn_blocking(move || {
        smol::block_on(zero_wait_alias::<
            aioduct::runtime::SmolRuntime,
            aioduct::runtime::smol_rt::TcpConnector,
            SendMode,
        >(&peer))
    })
    .await
    .unwrap();
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h2_zero_wait_alias_dns() {
    let peer = h2_peer(false).await;
    run_compio_off_tokio(move || {
        aioduct::runtime::CompioRuntime::block_on(zero_wait_alias::<
            aioduct::runtime::CompioRuntime,
            aioduct::runtime::compio_rt::TcpConnector,
            aioduct::LocalMode,
        >(&peer))
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn an_existing_alias_with_slow_dns_allows_an_exact_handoff() {
    let peer = h2_peer(false).await;
    let (resolver, starts, _dns) = pause_b_dns_after(peer.addr, 1);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/gated"))
        .unwrap()
        .send()
        .await
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let mut queued = Box::pin(client.get(&peer.url(B, "/exact")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(*starts.borrow(), 2);
    peer.release.send(true).unwrap();
    assert_eq!(held.bytes().await.unwrap(), "done");
    assert_eq!(queued.await.unwrap().status(), StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_ne!(wire[0].connection, wire[1].connection);
    assert_eq!(wire[0].connection, wire[2].connection);
    assert_eq!(*starts.borrow(), 2);
}

#[tokio::test]
async fn pending_alias_dns_respects_the_waiter_limit_and_pool_deadline() {
    let peer = h2_peer(false).await;
    let (resolver, starts, _dns) = pause_b_dns_after(peer.addr, 1);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_max_waiters(1)
        .pool_connection_wait_timeout(Duration::from_millis(100))
        .retry(RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(get(&peer, &client, A, "/warm").await, StatusCode::OK);
    let mut older = Box::pin(client.get(&peer.url(B, "/older")).unwrap().send());
    assert!(futures_util::poll!(&mut older).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    let mut younger = Box::pin(client.get(&peer.url(B, "/younger")).unwrap().send());
    let std::task::Poll::Ready(Err(error)) = futures_util::poll!(&mut younger) else {
        panic!("a full FIFO must reject the younger request while DNS is pending");
    };
    assert_eq!(
        (error.pool_limit_kind(), error.pool_limit_value()),
        (Some(aioduct::PoolLimitKind::MaxWaiters), Some(1))
    );
    let older_error = older.await.unwrap_err();
    assert!(matches!(
        older_error.inner().unwrap_or(&older_error),
        aioduct::AioductError::PoolWaitTimeout
    ));
    assert_eq!(*starts.borrow(), 3);
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (2, 1, 0)
    );
    assert_eq!(peer.requests().len(), 2);
    drop(held);
}

#[tokio::test]
async fn an_unstarted_dial_reuses_its_lookup_and_releases_its_reservation() {
    for wait in [Duration::ZERO, Duration::from_secs(2)] {
        let peer = h2_peer(false).await;
        let (resolver, starts, release) = pause_b_dns_after(peer.addr, 0);
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .resolver(resolver)
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(1)
            .pool_connection_wait_timeout(wait)
            .build()
            .unwrap();
        get(&peer, &client, A, "/warm").await;
        let mut cancelled = Box::pin(client.get(&peer.url(B, "/cancelled")).unwrap().send());
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert_eq!(*starts.borrow(), 1);
        assert_eq!(client.pool_stats().connections, 2);
        drop(cancelled);
        assert_eq!(client.pool_stats().connections, 1);
        let mut b = Box::pin(client.get(&peer.url(B, "/alias")).unwrap().send());
        assert!(futures_util::poll!(&mut b).is_pending());
        assert_eq!(*starts.borrow(), 2);
        let stats = client.pool_stats();
        assert_eq!((stats.connections, stats.waiters), (2, 0));
        release.send(true).unwrap();
        assert_eq!(b.await.unwrap().status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(*starts.borrow(), 2);
        assert_eq!(client.pool_stats().connections, 1);
        // The 421 excludes A. B can now use its only physical slot for a real dial.
        assert_eq!(get(&peer, &client, B, "/own").await, StatusCode::OK);
        assert_eq!(*starts.borrow(), 3);
        let wire = peer.requests();
        assert_eq!(wire.len(), 3);
        assert_eq!(wire[0].connection, wire[1].connection);
        assert_ne!(wire[0].connection, wire[2].connection);
    }
}

#[tokio::test]
async fn late_alias_dns_leaves_owner_credit_free_then_uses_the_original_ticket() {
    let peer = h2_peer(false).await;
    let (resolver, starts, dns) = pause_b_dns_after(peer.addr, 1);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held_b = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut older = Box::pin(client.get(&peer.url(B, "/alias")).unwrap().send());
    assert!(futures_util::poll!(&mut older).is_pending());
    assert_eq!(*starts.borrow(), 1);
    get(&peer, &client, A, "/warm").await;
    assert!(futures_util::poll!(&mut older).is_pending());
    assert_eq!(*starts.borrow(), 2);
    let held_a = client
        .get(&peer.url(A, "/gated"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut younger = Box::pin(client.get(&peer.url(A, "/next")).unwrap().send());
    assert!(futures_util::poll!(&mut younger).is_pending());
    dns.send(true).unwrap();
    assert!(futures_util::poll!(&mut older).is_pending());
    peer.release.send(true).unwrap();
    assert_eq!(held_a.bytes().await.unwrap(), "done");
    let (owner, alias) = futures_util::join!(younger, older);
    assert_eq!(alias.unwrap().status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(owner.unwrap().status(), StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(
        wire.iter().map(|r| &*r.host).collect::<Vec<_>>(),
        [B, A, A, B, A]
    );
    assert_ne!(wire[0].connection, wire[1].connection);
    assert!(wire[2..].iter().all(|r| r.connection == wire[1].connection));
    assert_eq!(*starts.borrow(), 2);
    drop(held_b);
}

#[tokio::test]
async fn a_queued_origin_requires_the_resolved_peer_even_with_a_matching_san() {
    let a = h2_peer(false).await;
    let b = h2_peer(false).await;
    let (a_addr, b_addr) = (a.addr, b.addr);
    let client = b
        .builder::<TokioRuntime, TcpConnector>()
        .tls(aioduct::tls::RustlsConnector::with_extra_roots(&[
            a.root.clone(),
            b.root.clone(),
        ]))
        .resolver(move |request: aioduct::ResolveRequest| {
            let addr = if request.host == B { b_addr } else { a_addr };
            async move { Ok(vec![addr]) }
        })
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held = client
        .get(&b.url(B, "/gated"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut queued = Box::pin(client.get(&b.url(B, "/next")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    get(&a, &client, A, "/warm").await;
    assert!(futures_util::poll!(&mut queued).is_pending());
    // The same A connection has credit for a wildcard name resolving to A.
    assert_eq!(
        get(&a, &client, "c.churn.pool.test", "/other").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    b.release.send(true).unwrap();
    assert_eq!(held.bytes().await.unwrap(), "done");
    assert_eq!(queued.await.unwrap().status(), StatusCode::OK);
    let wire = b.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);
    assert!(a.requests().iter().all(|r| r.host != B));
}

#[tokio::test]
async fn a_fast_alias_respects_the_full_target_queue_while_its_dns_is_pending() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let peer = h2_peer(false).await;
    let addr = peer.addr;
    let calls = AtomicUsize::new(0);
    let (release, dns) = tokio::sync::watch::channel(false);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(move |request: aioduct::ResolveRequest| {
            let delay = request.host == B && calls.fetch_add(1, Ordering::Relaxed) == 1;
            let mut dns = dns.clone();
            async move {
                if delay {
                    dns.wait_for(|done| *done).await.unwrap();
                }
                Ok(vec![addr])
            }
        })
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_max_waiters(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut queued = Box::pin(client.get(&peer.url(B, "/older")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    get(&peer, &client, A, "/warm").await;
    assert!(futures_util::poll!(&mut queued).is_pending());
    let error = client
        .get(&peer.url(B, "/younger"))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        error.pool_limit_kind(),
        Some(aioduct::PoolLimitKind::MaxWaiters)
    );
    release.send(true).unwrap();
    assert_eq!(
        queued.await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[1].connection, wire[2].connection);
    drop(held);
}

#[tokio::test]
async fn chunk_download_recovers_a_coalesced_get_probe_on_a_different_connection() {
    let peer = h2_peer(false).await;
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    assert_eq!(get(&peer, &client, A, "/warm").await, StatusCode::OK);
    let result = client
        .chunk_download(&peer.url(B, "/file"))
        .probe(aioduct::Probe::Get)
        .download()
        .await
        .unwrap();
    assert!(result.data.is_empty());
    let seen = peer.requests();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].connection, seen[1].connection);
    assert_eq!(seen[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_ne!(seen[1].connection, seen[2].connection);
    assert_eq!(budget.available(), 0);
}
