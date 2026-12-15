#[cfg(feature = "tokio")]
use std::convert::Infallible;
#[cfg(feature = "tokio")]
use std::time::Duration;

#[cfg(feature = "tokio")]
use aioduct::HttpEngineSend;
#[cfg(feature = "tokio")]
use aioduct::runtime::TokioRuntime;
#[cfg(feature = "tokio")]
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::H1Server;
#[cfg(feature = "tokio")]
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http::StatusCode;
use http::header::LOCATION;
use http_body_util::Full;
use hyper::Response;

#[cfg(feature = "tokio")]
#[derive(Clone, Default)]
struct RetryTargetObserver {
    targets: std::sync::Arc<std::sync::Mutex<Vec<http::Uri>>>,
}

#[cfg(feature = "tokio")]
struct RetryTargetObservation {
    targets: std::sync::Arc<std::sync::Mutex<Vec<http::Uri>>>,
    current: std::sync::Mutex<Option<http::Uri>>,
}

#[cfg(feature = "tokio")]
impl aioduct::Observer for RetryTargetObserver {
    type Context = ();
    type Observation = RetryTargetObservation;
    type ConnectionObservation = aioduct::NoopConnectionObservation;
    fn begin(
        &self,
        _: aioduct::RequestInfo<'_>,
        _: Option<()>,
    ) -> (aioduct::Interest, Self::Observation) {
        (
            aioduct::Interest::ATTEMPT,
            RetryTargetObservation {
                targets: self.targets.clone(),
                current: std::sync::Mutex::new(None),
            },
        )
    }

    fn begin_connection(&self) -> (aioduct::Interest, Self::ConnectionObservation) {
        (aioduct::Interest::EMPTY, aioduct::NoopConnectionObservation)
    }
}

#[cfg(feature = "tokio")]
impl aioduct::RequestObservation for RetryTargetObservation {
    fn on_attempt(&self, event: &aioduct::AttemptEvent<'_>) {
        match event {
            aioduct::AttemptEvent::Started { uri, .. } => {
                *self.current.lock().unwrap() = Some((*uri).clone())
            }
            aioduct::AttemptEvent::RetryScheduled { .. } => {
                if let Some(uri) = self.current.lock().unwrap().as_ref() {
                    self.targets.lock().unwrap().push(uri.clone());
                }
            }
            _ => {}
        }
    }
}

//= references/rfc/rfc9110.txt#section-10.2.2
//# If the Location value provided in a 3xx (Redirection) response does
//# not have a fragment component, a user agent MUST process the
//# redirection as if the value inherits the fragment component of the
//# URI reference used to generate the target URI (i.e., the redirection
//# inherits the original reference's fragment, if any).
#[cfg(feature = "tokio")]
#[tokio::test]
async fn redirect_should_preserve_fragment_when_location_has_none() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("");
        if path == "/page" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/target")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::new(Full::new(Bytes::from(format!(
                "path={path} query={query}"
            )))))
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Request with a fragment: the fragment #section1 should be inherited
    // by the redirect target since Location has no fragment of its own.
    let resp = client
        .get(&format!("http://{addr}/page#section1"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    // Fragments are client-side (not part of http::Uri), so verify via
    // Response::fragment() rather than url().to_string().
    assert_eq!(
        resp.fragment(),
        Some("section1"),
        "original fragment should be preserved across redirects"
    );
    assert!(
        resp.url().to_string().ends_with("/target"),
        "should redirect to /target"
    );
}

//= references/rfc/rfc9110.txt#section-10.2.2
//= reason=Contrast case: when Location carries its own fragment, it overrides the original fragment.
//# If the Location value provided in a 3xx (Redirection) response does
//# not have a fragment component, a user agent MUST process the
//# redirection as if the value inherits the fragment component of the
//# URI reference used to generate the target URI (i.e., the redirection
//# inherits the original reference's fragment, if any).
#[cfg(feature = "tokio")]
#[tokio::test]
async fn redirect_location_fragment_overrides_original() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/page" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/target#newsection")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::new(Full::new(Bytes::from("ok"))))
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/page#oldsection"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    // Location fragment takes priority over original fragment.
    assert_eq!(
        resp.fragment(),
        Some("newsection"),
        "Location fragment should override original fragment"
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn configured_retry_preserves_fragment_selected_by_redirect() {
    let target_attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let server_attempts = target_attempts.clone();
    let (addr, _) = h1_server_with(move |req| {
        let attempts = server_attempts.clone();
        async move {
            if req.uri().path() == "/start" {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .status(302)
                        .header("location", "/target#redirect-fragment")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }

            assert_eq!(req.uri().path(), "/target");
            let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::builder()
                .status(if attempt == 0 { 503 } else { 200 })
                .body(Full::new(Bytes::from_static(b"done")))
                .unwrap())
        }
    })
    .await;

    let observer = RetryTargetObserver::default();
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .observer(observer.clone())
        .build()
        .unwrap();
    let response = client
        .get(&format!("http://{addr}/start#original-fragment"))
        .unwrap()
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::ZERO),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.fragment(), Some("redirect-fragment"));
    assert_eq!(target_attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    let targets = observer.targets.lock().unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].path(), "/target");
}

fn spawn_fragment_redirect_server(location: &'static str) -> H1Server {
    H1Server::spawn(move |req| async move {
        match req.uri().path() {
            "/start" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, location)
                .body(Full::new(Bytes::new()))
                .unwrap()),
            "/target" => Ok(Response::new(Full::new(Bytes::from_static(b"ok")))),
            other => panic!("unexpected redirect path {other}"),
        }
    })
}

fn spawn_two_hop_empty_fragment_server() -> H1Server {
    H1Server::spawn(|req| async move {
        match req.uri().path() {
            "/start" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "/mid#")
                .body(Full::new(Bytes::new()))
                .unwrap()),
            "/mid" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "/target")
                .body(Full::new(Bytes::new()))
                .unwrap()),
            "/target" => Ok(Response::new(Full::new(Bytes::from_static(b"ok")))),
            other => panic!("unexpected redirect path {other}"),
        }
    })
}

//= references/rfc/rfc9110.txt#section-10.2.2
//= reason=Contrast case: an explicit empty Location fragment ("#") is present per RFC 3986 §4.1 and overrides any original fragment rather than inheriting it.
//# If the Location value provided in a 3xx (Redirection) response does
//# not have a fragment component, a user agent MUST process the
//# redirection as if the value inherits the fragment component of the
//# URI reference used to generate the target URI (i.e., the redirection
//# inherits the original reference's fragment, if any).
fn assert_empty_location_fragment_overrides_original<B>(response: &aioduct::Response<B>) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.fragment(),
        Some(""),
        "explicit empty Location fragment (`#`) must override the original fragment"
    );
    assert_eq!(response.url().path(), "/target");
}

//= references/rfc/rfc9110.txt#section-10.2.2
//# If the Location value provided in a 3xx (Redirection) response does
//# not have a fragment component, a user agent MUST process the
//# redirection as if the value inherits the fragment component of the
//# URI reference used to generate the target URI (i.e., the redirection
//# inherits the original reference's fragment, if any).
fn assert_original_empty_fragment_inherited<B>(response: &aioduct::Response<B>) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.fragment(),
        Some(""),
        "original explicit empty fragment (`#`) must be inherited when Location has none"
    );
    assert_eq!(response.url().path(), "/target");
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_fragment_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::RuntimeCompletion as _;

                use super::super::super::{
                    assert_empty_location_fragment_overrides_original,
                    assert_original_empty_fragment_inherited, spawn_fragment_redirect_server,
                    spawn_two_hop_empty_fragment_server,
                };

                #[test]
                fn empty_location_fragment_overrides_original() {
                    aioduct::runtime::$runtime::block_on(async {
                        let server = spawn_fragment_redirect_server("/target#");
                        let response = aioduct::$client::new()
                            .get(&format!("http://{}/start#orig", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_empty_location_fragment_overrides_original(&response);
                    })
                    .unwrap();
                }

                #[test]
                fn inherits_original_empty_fragment_when_location_has_none() {
                    aioduct::runtime::$runtime::block_on(async {
                        let server = spawn_fragment_redirect_server("/target");
                        let response = aioduct::$client::new()
                            .get(&format!("http://{}/start#", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_original_empty_fragment_inherited(&response);
                    })
                    .unwrap();
                }

                #[test]
                fn empty_location_fragment_persists_across_subsequent_fragmentless_hop() {
                    aioduct::runtime::$runtime::block_on(async {
                        let server = spawn_two_hop_empty_fragment_server();
                        let response = aioduct::$client::new()
                            .get(&format!("http://{}/start#orig", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_original_empty_fragment_inherited(&response);
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_fragment_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_fragment_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use aioduct::RuntimeCompletion as _;

            use super::super::super::{
                assert_empty_location_fragment_overrides_original,
                assert_original_empty_fragment_inherited, spawn_fragment_redirect_server,
                spawn_two_hop_empty_fragment_server,
            };

            #[test]
            fn empty_location_fragment_overrides_original() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let server = spawn_fragment_redirect_server("/target#");
                    let response = aioduct::CompioClient::new()
                        .get_local(&format!("http://{}/start#orig", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_empty_location_fragment_overrides_original(&response);
                })
                .unwrap();
            }

            #[test]
            fn inherits_original_empty_fragment_when_location_has_none() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let server = spawn_fragment_redirect_server("/target");
                    let response = aioduct::CompioClient::new()
                        .get_local(&format!("http://{}/start#", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_original_empty_fragment_inherited(&response);
                })
                .unwrap();
            }

            #[test]
            fn empty_location_fragment_persists_across_subsequent_fragmentless_hop() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let server = spawn_two_hop_empty_fragment_server();
                    let response = aioduct::CompioClient::new()
                        .get_local(&format!("http://{}/start#orig", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_original_empty_fragment_inherited(&response);
                })
                .unwrap();
            }
        }
    }
}
