use super::{
    A, Arc, B, Bytes, Duration, Mutex, Peer, RetryDecision, RetryOutcome, StatusCode, TcpConnector,
    TokioRuntime, get, h2_peer_responding, retry,
};
use aioduct::{
    AioductError, MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig,
    MessageSignatureError, RetryBudget,
};
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

fn response(status: StatusCode) -> http::Response<Bytes> {
    let mut reply = http::Response::builder().status(status);
    if status == StatusCode::UNAUTHORIZED {
        reply = reply.header(
            WWW_AUTHENTICATE,
            r#"Digest realm="pool", nonce="fixed", qop="auth""#,
        );
    }
    reply.body(Bytes::new()).unwrap()
}

fn nonce_count(parts: &http::request::Parts) -> Option<u32> {
    let value = parts.headers.get(AUTHORIZATION)?.to_str().unwrap();
    let nc = value
        .split(", ")
        .find_map(|field| field.strip_prefix("nc="))
        .unwrap();
    Some(u32::from_str_radix(nc, 16).unwrap())
}

#[tokio::test]
async fn each_configured_replay_refreshes_the_digest_nonce_count() {
    let wire = Arc::new(Mutex::new(Vec::new()));
    let seen = wire.clone();
    let peer = h2_peer_responding(move |_, id, sni, parts, _| {
        if parts.uri.path() == "/warm" {
            return response(StatusCode::OK);
        }
        let nc = nonce_count(parts);
        let status = match (sni, nc) {
            (_, None) => StatusCode::UNAUTHORIZED,
            (A, Some(1)) => StatusCode::MISDIRECTED_REQUEST,
            (B, Some(2)) if seen.lock().unwrap().len() == 2 => StatusCode::SERVICE_UNAVAILABLE,
            (B, Some(3)) => StatusCode::OK,
            _ => StatusCode::UNAUTHORIZED,
        };
        seen.lock().unwrap().push((id, nc));
        response(status)
    })
    .await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry())
        .digest_auth("user", format!("test-{}", peer.addr.port()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let status = get(&peer, &client, B, "/digest").await;
    assert_eq!(
        *wire.lock().unwrap(),
        [(1, None), (1, Some(1)), (2, Some(2)), (2, Some(3))]
    );
    assert_eq!(status, StatusCode::OK);
}

type NonceTrace = Arc<Mutex<Vec<(usize, Option<u32>)>>>;

#[tokio::test]
async fn cross_origin_redirect_drops_the_digest_challenge_on_subsequent_replays() {
    let wire = Arc::new(Mutex::new(Vec::new()));
    let seen = wire.clone();
    let peer = h2_peer_responding(move |_, _, sni, parts, _| {
        let path = parts.uri.path();
        if path == "/warm" {
            return response(StatusCode::OK);
        }
        let nc = nonce_count(parts);
        let mut seen = seen.lock().unwrap();
        seen.push((parts.uri.host().unwrap().to_owned(), nc));
        match (path, sni, nc) {
            ("/digest", _, None) => response(StatusCode::UNAUTHORIZED),
            ("/digest", A, Some(1)) => response(StatusCode::MISDIRECTED_REQUEST),
            ("/digest", B, Some(2)) => http::Response::builder()
                .status(StatusCode::FOUND)
                .header(
                    http::header::LOCATION,
                    format!("https://{A}:{}/redirected", parts.uri.port_u16().unwrap()),
                )
                .body(Bytes::new())
                .unwrap(),
            ("/redirected", _, None) if seen.len() == 4 => {
                response(StatusCode::SERVICE_UNAVAILABLE)
            }
            ("/redirected", _, None) => response(StatusCode::OK),
            other => panic!("unexpected GET: {other:?}"),
        }
    })
    .await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry())
        .digest_auth("user", format!("test-{}", peer.addr.port()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    assert_eq!(get(&peer, &client, B, "/digest").await, StatusCode::OK);
    let wire = wire.lock().unwrap();
    let trace: Vec<_> = wire.iter().map(|(host, nc)| (host.as_str(), *nc)).collect();
    assert_eq!(
        trace,
        [(B, None), (B, Some(1)), (B, Some(2)), (A, None), (A, None)]
    );
}

async fn challenge_after_421(issued: Arc<Notify>, wire: NonceTrace) -> Peer {
    h2_peer_responding(move |_, id, sni, parts, _| {
        if parts.uri.path() == "/warm" {
            return response(StatusCode::OK);
        }
        let mut wire = wire.lock().unwrap();
        wire.push((id, nonce_count(parts)));
        let status = if sni == A {
            StatusCode::MISDIRECTED_REQUEST
        } else if nonce_count(parts).is_none() {
            issued.notify_one();
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::OK
        };
        response(status)
    })
    .await
}

fn config() -> MessageSignatureConfig {
    MessageSignatureConfig::new("sig")
        .unwrap()
        .component(MessageSignatureComponent::path())
}

#[tokio::test]
async fn digest_signer_error_releases_eligibility_for_the_configured_retry() {
    let wire = Arc::default();
    let peer = challenge_after_421(Arc::default(), Arc::clone(&wire)).await;
    let budget = RetryBudget::new(3, 0);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let client =
        peer.builder::<TokioRuntime, TcpConnector>()
            .retry(retry().max_retries(3).budget(budget.clone()).classify(
                |ctx| match ctx.outcome() {
                    RetryOutcome::Error(_) => RetryDecision::Retry,
                    _ => RetryDecision::UseDefault,
                },
            ))
            .digest_auth("user", format!("test-{}", peer.addr.port()))
            .message_signature_async(config(), move |base: MessageSignatureBase| {
                let fail = base.as_str().contains("/digest")
                    && observed.fetch_add(1, Ordering::SeqCst) == 2;
                async move {
                    if fail {
                        return Err(AioductError::from(MessageSignatureError::Signer(
                            "test signer".into(),
                        )));
                    }
                    Ok(vec![1])
                }
            })
            .build()
            .unwrap();
    get(&peer, &client, A, "/warm").await;
    assert_eq!(get(&peer, &client, B, "/digest").await, StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert_eq!(
        *wire.lock().unwrap(),
        [(1, None), (2, None), (2, None), (2, Some(2))]
    );
    assert_eq!(budget.available(), 0);
}

#[tokio::test]
async fn digest_signer_obeys_the_original_421_deadline_on_every_poll() {
    let run = async |signer_already_started: bool| {
        let issued = Arc::new(Notify::new());
        let wire = Arc::default();
        let peer = challenge_after_421(issued.clone(), Arc::clone(&wire)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let started = Arc::new(Notify::new());
        let entered = started.clone();
        let resume = Arc::new(Notify::new());
        let gate = resume.clone();
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .retry(retry())
            .digest_auth("user", format!("test-{}", peer.addr.port()))
            .message_signature_async(config(), move |base: MessageSignatureBase| {
                let challenge =
                    base.as_str().contains("/digest") && count.fetch_add(1, Ordering::SeqCst) == 2;
                let entered = entered.clone();
                let gate = gate.clone();
                async move {
                    if challenge {
                        assert!(signer_already_started, "signer entered after expiry");
                        entered.notify_one();
                        gate.notified().await;
                        panic!("expired signer was polled again");
                    }
                    Ok(vec![1])
                }
            })
            .build()
            .unwrap();
        get(&peer, &client, A, "/warm").await;
        let timeout = Duration::from_millis(180);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut send = Box::pin(
            client
                .get(&peer.url(B, "/digest"))
                .unwrap()
                .timeout(timeout)
                .send(),
        );
        let checkpoint = if signer_already_started {
            started
        } else {
            issued
        };
        tokio::select! { biased;
            () = checkpoint.notified() => {},
            result = &mut send => panic!("request ended before Digest checkpoint: {result:?}"),
        }
        tokio::time::sleep_until(deadline + Duration::from_millis(15)).await;
        resume.notify_one();
        let error = send.await.unwrap_err();
        assert!(matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::Timeout
        ));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            if signer_already_started { 3 } else { 2 }
        );
        assert_eq!(*wire.lock().unwrap(), [(1, None), (2, None)]);
    };
    tokio::join!(run(false), run(true));
}
