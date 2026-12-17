use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use aioduct::{
    Interest, NoopConnectionObservation, Observer, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestStart, ResponseBodyEvent,
    ResponseHeaders, RuntimeCompletion,
};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};

fn spawn_h1_ok_server(body: &'static [u8]) -> H1Server {
    H1Server::spawn(move |_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap())
    })
}

fn spawn_h1_drain_and_ok_server(body: &'static [u8]) -> H1Server {
    H1Server::spawn(move |req| async move {
        let _ = req.into_body().collect().await.unwrap();
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap())
    })
}

fn closed_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn incoming_forward_post(path: &str, body: &'static [u8]) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, "downstream.test")
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BeginRecord {
    method: Method,
    path: String,
    context: Option<u64>,
}

#[derive(Default)]
struct ContextState {
    begins: Vec<BeginRecord>,
    starts: usize,
    headers: usize,
    finishes: Vec<&'static str>,
}

#[derive(Clone, Default)]
struct ContextObserver {
    state: Arc<Mutex<ContextState>>,
}

impl ContextObserver {
    fn begins(&self) -> Vec<BeginRecord> {
        self.state.lock().unwrap().begins.clone()
    }

    fn starts(&self) -> usize {
        self.state.lock().unwrap().starts
    }

    fn headers(&self) -> usize {
        self.state.lock().unwrap().headers
    }

    fn finishes(&self) -> Vec<&'static str> {
        self.state.lock().unwrap().finishes.clone()
    }
}

impl Observer for ContextObserver {
    type Context = u64;
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, request: RequestInfo<'_>, context: Option<u64>) -> (Interest, Self) {
        self.state.lock().unwrap().begins.push(BeginRecord {
            method: request.method.clone(),
            path: request.initial_uri.path().to_owned(),
            context,
        });
        (
            Interest::REQUEST_START | Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH,
            self.clone(),
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

impl RequestObservation for ContextObserver {
    fn on_request_start(&self, _event: &RequestStart<'_>) {
        self.state.lock().unwrap().starts += 1;
    }

    fn on_response_headers(&self, _event: &ResponseHeaders) {
        self.state.lock().unwrap().headers += 1;
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let label = match event.reason {
            RequestFinishReason::Ended => "ended",
            RequestFinishReason::Failed { .. } => "failed",
            RequestFinishReason::ConsumerAbandoned => "consumer_abandoned",
            RequestFinishReason::ExecutionAbandoned => "execution_abandoned",
            RequestFinishReason::HandedOff => "handed_off",
            _ => "other",
        };
        self.state.lock().unwrap().finishes.push(label);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ForwardEvent {
    Begin(Method, String),
    RequestStart,
    AttemptStarted(u64),
    RequestBodyEnded(Option<u64>),
    RequestBodyFailed,
    ResponseHeaders(StatusCode),
    ResponseBodyEnded,
    ResponseBodyFailed,
    ResponseBodyAbandoned,
    ResponseBodyHandedOff,
    RequestFinishEnded,
    RequestFinishFailed,
    RequestFinishOther,
}

#[derive(Clone, Default)]
struct ForwardObserver {
    events: Arc<Mutex<Vec<ForwardEvent>>>,
}

impl ForwardObserver {
    fn events(&self) -> Vec<ForwardEvent> {
        self.events.lock().unwrap().clone()
    }

    fn push(&self, event: ForwardEvent) {
        self.events.lock().unwrap().push(event);
    }
}

impl Observer for ForwardObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, request: RequestInfo<'_>, _context: Option<()>) -> (Interest, Self) {
        self.push(ForwardEvent::Begin(
            request.method.clone(),
            request.initial_uri.path().to_owned(),
        ));
        (
            Interest::REQUEST_START
                | Interest::ATTEMPT
                | Interest::REQUEST_BODY
                | Interest::RESPONSE_HEADERS
                | Interest::RESPONSE_BODY
                | Interest::REQUEST_FINISH,
            self.clone(),
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

impl RequestObservation for ForwardObserver {
    fn on_request_start(&self, _event: &RequestStart<'_>) {
        self.push(ForwardEvent::RequestStart);
    }

    fn on_attempt(&self, event: &aioduct::AttemptEvent<'_>) {
        if let aioduct::AttemptEvent::Started { attempt, .. } = event {
            self.push(ForwardEvent::AttemptStarted(*attempt));
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        let fact = match event {
            RequestBodyEvent::Ended { bytes, .. } => ForwardEvent::RequestBodyEnded(*bytes),
            RequestBodyEvent::Failed { .. } => ForwardEvent::RequestBodyFailed,
            _ => return,
        };
        self.push(fact);
    }

    fn on_response_headers(&self, event: &ResponseHeaders) {
        self.push(ForwardEvent::ResponseHeaders(event.response.status));
    }

    fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
        let fact = match event {
            ResponseBodyEvent::Ended { .. } => ForwardEvent::ResponseBodyEnded,
            ResponseBodyEvent::Failed { .. } => ForwardEvent::ResponseBodyFailed,
            ResponseBodyEvent::Abandoned { .. } => ForwardEvent::ResponseBodyAbandoned,
            ResponseBodyEvent::HandedOff { .. } => ForwardEvent::ResponseBodyHandedOff,
            _ => return,
        };
        self.push(fact);
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let fact = match event.reason {
            RequestFinishReason::Ended => ForwardEvent::RequestFinishEnded,
            RequestFinishReason::Failed { .. } => ForwardEvent::RequestFinishFailed,
            RequestFinishReason::ConsumerAbandoned
            | RequestFinishReason::ExecutionAbandoned
            | RequestFinishReason::HandedOff => ForwardEvent::RequestFinishOther,
            _ => ForwardEvent::RequestFinishOther,
        };
        self.push(fact);
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! observability_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;
                use aioduct_test_support::observation::TestObserver;
                use http::{Method, StatusCode};

                use super::super::super::{
                    BeginRecord, ContextObserver, ForwardEvent, ForwardObserver, RuntimeCompletion,
                    closed_loopback_addr, incoming_forward_post, spawn_h1_drain_and_ok_server,
                    spawn_h1_ok_server,
                };

                #[test]
                fn successful_request_emits_start_headers_and_single_body_finish() {
                    let server = spawn_h1_ok_server(b"hello observability");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let observer = TestObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let before_body = observer.phases();
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|fact| fact.as_str() == "RequestStart")
                                .count(),
                            1,
                            "expected single RequestStart before body read: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|fact| fact.as_str() == "ResponseHeaders")
                                .count(),
                            1,
                            "expected single ResponseHeaders before body read: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|fact| fact.as_str() == "ResponseBodyEnded")
                                .count(),
                            0,
                            "ResponseBodyEnded must not fire before body completes: {before_body:?}"
                        );
                        assert!(
                            !before_body
                                .iter()
                                .any(|fact| fact.starts_with("RequestFinish(")),
                            "RequestFinish must not fire before body completes: {before_body:?}"
                        );

                        assert_eq!(response.text().await.unwrap(), "hello observability");

                        let after_body = observer.phases();
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|fact| fact.as_str() == "ResponseBodyEnded")
                                .count(),
                            1,
                            "expected single ResponseBodyEnded after body read: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|fact| fact.as_str() == "RequestFinish(Ended)")
                                .count(),
                            1,
                            "expected single RequestFinish(Ended) after body read: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|fact| fact.starts_with("RequestFinish("))
                                .count(),
                            1,
                            "expected exactly one terminal RequestFinish event: {after_body:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn failed_request_emits_start_and_single_error_finish() {
                    let closed_addr = closed_loopback_addr();
                    let url = format!("http://{closed_addr}/");

                    $runtime::block_on(async {
                        let observer = TestObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client.get(&url).unwrap().send().await.unwrap_err();
                        assert!(
                            err.is_connect(),
                            "expected connect error against closed port, got {err:?}"
                        );

                        let phases = observer.phases();
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "RequestStart")
                                .count(),
                            1,
                            "expected single RequestStart on failed request: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "AttemptStarted")
                                .count(),
                            1,
                            "expected single AttemptStarted on failed request: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "AttemptFailed")
                                .count(),
                            1,
                            "expected single AttemptFailed on failed request: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "ResponseHeaders")
                                .count(),
                            0,
                            "failed connect must not emit ResponseHeaders: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "ResponseBodyEnded")
                                .count(),
                            0,
                            "failed connect must not emit ResponseBodyEnded: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.as_str() == "Established")
                                .count(),
                            0,
                            "failed connect must not emit Established: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.starts_with("RequestFinish(Failed"))
                                .count(),
                            1,
                            "expected single RequestFinish(Failed) terminal event: {phases:?}"
                        );
                        assert_eq!(
                            phases
                                .iter()
                                .filter(|fact| fact.starts_with("RequestFinish("))
                                .count(),
                            1,
                            "expected exactly one RequestFinish event without double-finish: {phases:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn disable_observation_suppresses_only_disabled_request() {
                    let server = spawn_h1_ok_server(b"ok");
                    let url = format!("http://{}/check", server.addr);

                    $runtime::block_on(async {
                        let observer = ContextObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let suppressed = client
                            .get(&url)
                            .unwrap()
                            .disable_observation()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(suppressed.status(), StatusCode::OK);
                        assert_eq!(suppressed.text().await.unwrap(), "ok");

                        assert!(
                            observer.begins().is_empty(),
                            "disable_observation must skip Observer::begin"
                        );
                        assert_eq!(observer.starts(), 0);
                        assert_eq!(observer.headers(), 0);
                        assert!(observer.finishes().is_empty());

                        let observed = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(observed.status(), StatusCode::OK);
                        assert_eq!(observed.text().await.unwrap(), "ok");

                        assert_eq!(
                            observer.begins(),
                            vec![BeginRecord {
                                method: Method::GET,
                                path: "/check".to_owned(),
                                context: None,
                            }]
                        );
                        assert_eq!(observer.starts(), 1);
                        assert_eq!(observer.headers(), 1);
                        assert_eq!(observer.finishes(), vec!["ended"]);
                    })
                    .unwrap();
                }

                #[test]
                fn observation_context_is_scoped_to_each_request() {
                    let server = spawn_h1_ok_server(b"ctx-ok");
                    let first_url = format!("http://{}/first", server.addr);
                    let second_url = format!("http://{}/second", server.addr);
                    let third_url = format!("http://{}/third", server.addr);

                    $runtime::block_on(async {
                        let observer = ContextObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first = client
                            .get(&first_url)
                            .unwrap()
                            .observation_context(42)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(first.text().await.unwrap(), "ctx-ok");

                        let second = client.get(&second_url).unwrap().send().await.unwrap();
                        assert_eq!(second.text().await.unwrap(), "ctx-ok");

                        let third = client
                            .get(&third_url)
                            .unwrap()
                            .observation_context(99)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(third.text().await.unwrap(), "ctx-ok");

                        assert_eq!(
                            observer.begins(),
                            vec![
                                BeginRecord {
                                    method: Method::GET,
                                    path: "/first".to_owned(),
                                    context: Some(42),
                                },
                                BeginRecord {
                                    method: Method::GET,
                                    path: "/second".to_owned(),
                                    context: None,
                                },
                                BeginRecord {
                                    method: Method::GET,
                                    path: "/third".to_owned(),
                                    context: Some(99),
                                },
                            ]
                        );
                        assert_eq!(observer.starts(), 3);
                        assert_eq!(observer.headers(), 3);
                        assert_eq!(observer.finishes(), vec!["ended", "ended", "ended"]);
                    })
                    .unwrap();
                }

                #[test]
                fn connection_establishment_and_pool_reuse_observation() {
                    let server = spawn_h1_ok_server(b"reuse-ok");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let observer = TestObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(first.text().await.unwrap(), "reuse-ok");

                        let after_first = observer.phases();
                        assert_eq!(server.counter.connections(), 1);
                        assert_eq!(server.counter.requests(), 1);
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "PoolLookup(Miss)")
                                .count(),
                            1,
                            "first request should observe pool miss: {after_first:?}"
                        );
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "PoolLookup(Hit)")
                                .count(),
                            0,
                            "first request must not observe pool hit: {after_first:?}"
                        );
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "AcquisitionComplete(Dns)")
                                .count(),
                            1,
                            "first request should observe DNS acquisition: {after_first:?}"
                        );
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "AcquisitionComplete(TcpConnect)")
                                .count(),
                            1,
                            "first request should observe TCP connect acquisition phase: {after_first:?}"
                        );
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "EstablishmentComplete(TcpConnect)")
                                .count(),
                            1,
                            "first request should observe physical TCP connect establishment: {after_first:?}"
                        );
                        assert_eq!(
                            after_first
                                .iter()
                                .filter(|fact| fact.as_str() == "Established")
                                .count(),
                            1,
                            "first request should establish one physical connection: {after_first:?}"
                        );

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(second.text().await.unwrap(), "reuse-ok");

                        let after_second = observer.phases();
                        assert_eq!(server.counter.connections(), 1);
                        assert_eq!(server.counter.requests(), 2);
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "PoolLookup(Miss)")
                                .count(),
                            1,
                            "second reused request must not record another pool miss: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "PoolLookup(Hit)")
                                .count(),
                            1,
                            "second reused request should observe pool hit: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "AcquisitionComplete(Dns)")
                                .count(),
                            1,
                            "second reused request must not perform a new DNS acquisition: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "AcquisitionComplete(TcpConnect)")
                                .count(),
                            1,
                            "second reused request must not perform a new TCP connect acquisition: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "EstablishmentComplete(TcpConnect)")
                                .count(),
                            1,
                            "second reused request must not perform a new physical TCP connect: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "Established")
                                .count(),
                            1,
                            "second reused request must not establish a new physical connection: {after_second:?}"
                        );
                        assert_eq!(
                            after_second
                                .iter()
                                .filter(|fact| fact.as_str() == "RequestFinish(Ended)")
                                .count(),
                            2,
                            "both requests should emit RequestFinish(Ended): {after_second:?}"
                        );

                        let stats = client.pool_stats();
                        assert_eq!(stats.checkout_misses, 1);
                        assert_eq!(stats.checkout_hits, 1);
                    })
                    .unwrap();
                }

                #[test]
                fn disabled_connection_reuse_reports_skipped_pool_lookup_and_tcp_establishment() {
                    let server = spawn_h1_ok_server(b"plain-no-reuse");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let observer = TestObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "plain-no-reuse");

                        let recorded = observer.phases();
                        let joined = recorded.join("\n");
                        for expected in [
                            "AcquisitionComplete(Dns)",
                            "EstablishmentComplete(TcpConnect)",
                            "AcquisitionSkipped(PoolLookup, BypassedByConfiguration)",
                            "Started",
                            "AttemptStarted",
                            "ResponseHeaders",
                            "RequestFinish(Ended)",
                        ] {
                            assert!(
                                joined.contains(expected),
                                "observer should have recorded {expected}, got:\n{joined}"
                            );
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn forward_emits_request_and_response_lifecycle_callbacks() {
                    let server = spawn_h1_drain_and_ok_server(b"forwarded-ok");
                    let upstream_url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let observer = ForwardObserver::default();
                        let client = Client::builder()
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .forward(incoming_forward_post("/forwarded", b"payload"))
                            .upstream(upstream_url)
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let before_body = observer.events();
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| matches!(event, ForwardEvent::Begin(..)))
                                .count(),
                            1,
                            "forward should invoke Observer::begin once: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::RequestStart)
                                .count(),
                            1,
                            "forward should emit RequestStart before body read: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::AttemptStarted(1))
                                .count(),
                            1,
                            "forward should emit AttemptStarted(1) before body read: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::ResponseHeaders(StatusCode::OK))
                                .count(),
                            1,
                            "forward should emit ResponseHeaders before body read: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::ResponseBodyEnded)
                                .count(),
                            0,
                            "forward must not emit ResponseBodyEnded before body completes: {before_body:?}"
                        );
                        assert_eq!(
                            before_body
                                .iter()
                                .filter(|event| matches!(
                                    event,
                                    ForwardEvent::RequestFinishEnded
                                        | ForwardEvent::RequestFinishFailed
                                        | ForwardEvent::RequestFinishOther
                                ))
                                .count(),
                            0,
                            "forward must not emit RequestFinish before body completes: {before_body:?}"
                        );

                        assert_eq!(response.text().await.unwrap(), "forwarded-ok");

                        let after_body = observer.events();
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|event| {
                                    **event == ForwardEvent::Begin(Method::POST, "/forwarded".to_owned())
                                })
                                .count(),
                            1,
                            "forward begin should preserve POST /forwarded: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::RequestBodyEnded(Some(7)))
                                .count(),
                            1,
                            "forward should emit RequestBodyEnded with 7 payload bytes: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::ResponseBodyEnded)
                                .count(),
                            1,
                            "forward should emit single ResponseBodyEnded: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|event| **event == ForwardEvent::RequestFinishEnded)
                                .count(),
                            1,
                            "forward should emit single RequestFinishEnded: {after_body:?}"
                        );
                        assert_eq!(
                            after_body
                                .iter()
                                .filter(|event| matches!(
                                    event,
                                    ForwardEvent::RequestFinishFailed
                                        | ForwardEvent::RequestFinishOther
                                        | ForwardEvent::RequestBodyFailed
                                        | ForwardEvent::ResponseBodyFailed
                                        | ForwardEvent::ResponseBodyAbandoned
                                        | ForwardEvent::ResponseBodyHandedOff
                                ))
                                .count(),
                            0,
                            "successful forward must not emit failure or abandonment events: {after_body:?}"
                        );

                        let begin_pos = after_body
                            .iter()
                            .position(|event| matches!(event, ForwardEvent::Begin(..)))
                            .unwrap();
                        let start_pos = after_body
                            .iter()
                            .position(|event| *event == ForwardEvent::RequestStart)
                            .unwrap();
                        let attempt_pos = after_body
                            .iter()
                            .position(|event| *event == ForwardEvent::AttemptStarted(1))
                            .unwrap();
                        let headers_pos = after_body
                            .iter()
                            .position(|event| *event == ForwardEvent::ResponseHeaders(StatusCode::OK))
                            .unwrap();
                        let body_end_pos = after_body
                            .iter()
                            .position(|event| *event == ForwardEvent::ResponseBodyEnded)
                            .unwrap();
                        let finish_pos = after_body
                            .iter()
                            .position(|event| *event == ForwardEvent::RequestFinishEnded)
                            .unwrap();

                        assert!(begin_pos < start_pos, "Begin must precede RequestStart: {after_body:?}");
                        assert!(
                            start_pos < attempt_pos,
                            "RequestStart must precede AttemptStarted: {after_body:?}"
                        );
                        assert!(
                            attempt_pos < headers_pos,
                            "AttemptStarted must precede ResponseHeaders: {after_body:?}"
                        );
                        assert!(
                            headers_pos < body_end_pos,
                            "ResponseHeaders must precede ResponseBodyEnded: {after_body:?}"
                        );
                        assert!(
                            headers_pos < finish_pos,
                            "ResponseHeaders must precede RequestFinishEnded: {after_body:?}"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    observability_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    observability_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    observability_contract!(compio, CompioRuntime, CompioClient);
}
