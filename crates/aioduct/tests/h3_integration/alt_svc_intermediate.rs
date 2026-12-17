use std::time::Duration;

use aioduct::runtime::{ConnectorSend, RuntimePoll, TokioRuntime, tokio_rt::TcpConnector};
use aioduct::tls::{Certificate, RustlsConnector};
use aioduct::{HttpCache, HttpEngine, HttpEngineBuilder, RetryConfig};
use aioduct_test_server::{ConnectionCounter, h3::h3_server_streaming, tls::tls_server_with};
use bytes::Bytes;
use http::header::{
    ALT_SVC, AUTHORIZATION, CACHE_CONTROL, ETAG, IF_NONE_MATCH, LOCATION, WWW_AUTHENTICATE,
};
use http::{Response, StatusCode, Version};
use http_body_util::Full;

struct Peers {
    origin: String,
    target: String,
    roots: Vec<Certificate>,
    tcp: ConnectionCounter,
    quic: ConnectionCounter,
    other: ConnectionCounter,
}

impl Peers {
    async fn start(tcp_version: Version) -> Self {
        let (quic_addr, quic_cert, quic) = h3_server_streaming(|req, mut stream| async move {
            let mut head = Response::builder();
            if req.uri().path() == "/digest" {
                let auth = req.headers().get(AUTHORIZATION).unwrap().to_str().unwrap();
                assert!(auth.starts_with("Digest "));
                head = head.header(ALT_SVC, "clear");
            }
            stream.send_response(head.body(()).unwrap()).await.unwrap();
            stream
                .send_data(Bytes::copy_from_slice(req.uri().path().as_bytes()))
                .await
                .unwrap();
            stream.finish().await.unwrap();
        })
        .await;
        let (other_addr, other_cert, other) =
            tls_server_with(&[b"http/1.1"], move |req| async move {
                let mut head = Response::builder();
                if req.uri().path() == "/fill-cache" {
                    use std::fmt::Write;
                    let mut field = String::new();
                    for port in 1..5000 {
                        write!(field, r#"h2=":{port}","#).unwrap();
                    }
                    write!(field, r#"h3=":{}""#, quic_addr.port()).unwrap();
                    head = head.header(ALT_SVC, field);
                }
                Ok(head
                    .body(Full::new(Bytes::from_static(b"other origin")))
                    .unwrap())
            })
            .await;
        let alpn: &[u8] = match tcp_version {
            Version::HTTP_11 => b"http/1.1",
            Version::HTTP_2 => b"h2",
            _ => unreachable!(),
        };
        let (addr, cert, tcp) = tls_server_with(&[alpn], move |req| async move {
            assert_eq!(req.version(), tcp_version);
            let advertise = || {
                let params = match req.uri().query() {
                    Some("quoted-zero") => r#"; ma="0""#,
                    Some("escaped-zero") => r#"; ma="\0""#,
                    Some("escaped-space") => r#"; ma="\ 0""#,
                    Some("aged") => "; ma=60",
                    Some("extension") => r#"; note="a;ma=0;b""#,
                    _ => "",
                };
                let mut head = Response::builder()
                    .header(ALT_SVC, format!(r#"h3=":{}"{params}"#, quic_addr.port()));
                if req.uri().query() == Some("aged") {
                    head = head.header(http::header::AGE, "120");
                }
                head
            };
            let path = req.uri().path();
            let head = match path {
                "/redirect" => advertise()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, "/destination"),
                "/cross" => advertise().status(StatusCode::FOUND).header(
                    LOCATION,
                    format!("https://localhost:{}/destination", other_addr.port()),
                ),
                "/retry" => advertise().status(StatusCode::SERVICE_UNAVAILABLE),
                "/digest" if !req.headers().contains_key(AUTHORIZATION) => {
                    advertise().status(StatusCode::UNAUTHORIZED).header(
                        WWW_AUTHENTICATE,
                        r#"Digest realm="pool", nonce="first", qop="auth""#,
                    )
                }
                "/revalidate" | "/stale"
                    if req
                        .headers()
                        .get(IF_NONE_MATCH)
                        .is_some_and(|v| v == r#""v1""#) =>
                {
                    let status = if path == "/revalidate" {
                        StatusCode::NOT_MODIFIED
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    return Ok(advertise()
                        .status(status)
                        .body(Full::new(Bytes::new()))
                        .unwrap());
                }
                "/revalidate" | "/stale" => Response::builder()
                    .header(ALT_SVC, "clear")
                    .header(CACHE_CONTROL, "max-age=0, stale-if-error=3600")
                    .header(ETAG, r#""v1""#),
                "/fresh" => Response::builder()
                    .header(ALT_SVC, "clear")
                    .header(CACHE_CONTROL, "max-age=3600"),
                _ => Response::builder(),
            };
            Ok(head.body(Full::new(Bytes::from_static(b"TCP"))).unwrap())
        })
        .await;
        Self {
            origin: format!("https://localhost:{}", addr.port()),
            target: format!("https://localhost:{}", other_addr.port()),
            roots: [cert, quic_cert, other_cert]
                .into_iter()
                .map(|der| Certificate::from_der(der.to_vec()))
                .collect(),
            tcp,
            quic,
            other,
        }
    }

    fn builder<R: RuntimePoll, C: ConnectorSend + Default>(&self) -> HttpEngineBuilder<R, C> {
        HttpEngine::<R, C>::builder()
            .tls(RustlsConnector::with_extra_roots(&self.roots))
            .resolver(|request: aioduct::ResolveRequest| async move {
                Ok(vec![([127, 0, 0, 1], request.port).into()])
            })
            .alt_svc_h3(true)
            .unwrap()
            .timeout(Duration::from_secs(5))
    }

    async fn get<R: RuntimePoll, C: ConnectorSend>(
        &self,
        client: &HttpEngine<R, C>,
        path: &str,
    ) -> aioduct::Response {
        client
            .get(&format!("{}{path}", self.origin))
            .unwrap()
            .send()
            .await
            .unwrap()
    }
}

async fn check_retry<R: RuntimePoll, C: ConnectorSend + Default>(peers: Peers) {
    let client = peers
        .builder::<R, C>()
        .retry(
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::ZERO),
        )
        .build()
        .unwrap();
    let response = peers.get(&client, "/retry").await;
    assert_eq!(
        (response.status(), response.version()),
        (StatusCode::OK, Version::HTTP_3)
    );
    assert_eq!(response.text().await.unwrap(), "/retry");
    assert_eq!((peers.tcp.requests(), peers.quic.requests()), (1, 1));
}

#[tokio::test]
async fn status_retry_uses_the_503_advertisement() {
    for version in [Version::HTTP_11, Version::HTTP_2] {
        check_retry::<TokioRuntime, TcpConnector>(Peers::start(version).await).await;
    }
}

fn server_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[cfg(feature = "smol")]
#[test]
fn smol_status_retry_uses_the_503_advertisement() {
    let server = server_runtime();
    let peers = server.block_on(Peers::start(Version::HTTP_2));
    smol::block_on(check_retry::<
        aioduct::runtime::SmolRuntime,
        aioduct::runtime::smol_rt::TcpConnector,
    >(peers));
}

async fn check_redirect_route<R: RuntimePoll, C: ConnectorSend + Default>(
    peers: Peers,
    path: &str,
    expected_version: Version,
) {
    let client = peers.builder::<R, C>().build().unwrap();
    let response = peers.get(&client, path).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.url().path(), "/destination");
    let observed = (
        response.version(),
        peers.tcp.requests(),
        peers.quic.requests(),
    );
    let (tcp, h3, body) = if expected_version == Version::HTTP_3 {
        (1, 1, "/destination")
    } else {
        (2, 0, "TCP")
    };
    assert_eq!(observed, (expected_version, tcp, h3), "{path}");
    assert_eq!(response.text().await.unwrap(), body);
}

fn check_redirect(path: &str, origin_version: Version, expected_version: Version) {
    let server = server_runtime();
    let peers = || server.block_on(Peers::start(origin_version));
    server.block_on(check_redirect_route::<TokioRuntime, TcpConnector>(
        peers(),
        path,
        expected_version,
    ));
    #[cfg(feature = "smol")]
    smol::block_on(check_redirect_route::<
        aioduct::runtime::SmolRuntime,
        aioduct::runtime::smol_rt::TcpConnector,
    >(peers(), path, expected_version));
}

#[test]
fn relative_redirect_uses_the_302_advertisement() {
    check_redirect("/redirect", Version::HTTP_11, Version::HTTP_3);
}

#[test]
fn redirect_ignores_an_alternative_with_quoted_zero_lifetime() {
    for path in ["/redirect?quoted-zero", "/redirect?escaped-zero"] {
        check_redirect(path, Version::HTTP_2, Version::HTTP_2);
    }
}

#[test]
fn redirect_uses_default_lifetime_for_invalid_escaped_space() {
    check_redirect("/redirect?escaped-space", Version::HTTP_11, Version::HTTP_3);
}

#[test]
fn redirect_ignores_an_advertisement_older_than_its_lifetime() {
    check_redirect("/redirect?aged", Version::HTTP_11, Version::HTTP_11);
}

#[test]
fn redirect_ignores_ma_text_inside_a_quoted_extension() {
    check_redirect("/redirect?extension", Version::HTTP_11, Version::HTTP_3);
}

async fn check_capacity<R: RuntimePoll, C: ConnectorSend + Default>(peers: Peers) {
    let client = peers.builder::<R, C>().build().unwrap();
    let warm = peers.get(&client, "/redirect").await;
    assert_eq!(warm.version(), Version::HTTP_3);
    assert_eq!(warm.text().await.unwrap(), "/destination");

    let other = |path| client.get(&format!("{}{path}", peers.target)).unwrap();
    let fill = other("/fill-cache").send().await.unwrap();
    assert_eq!(fill.version(), Version::HTTP_11);
    assert_eq!(fill.text().await.unwrap(), "other origin");
    let first = peers.get(&client, "/next").await;
    let second = other("/next").send().await.unwrap();
    assert_eq!(
        (first.version(), second.version()),
        (Version::HTTP_11, Version::HTTP_3)
    );
    assert_eq!(first.text().await.unwrap(), "TCP");
    assert_eq!(second.text().await.unwrap(), "/next");
    assert_eq!(
        (
            peers.tcp.requests(),
            peers.other.requests(),
            peers.quic.requests()
        ),
        (2, 1, 2)
    );
}

#[test]
fn a_full_advertisement_cache_routes_the_evicted_origin_back_to_tcp() {
    let server = server_runtime();
    let peers = || server.block_on(Peers::start(Version::HTTP_11));
    server.block_on(check_capacity::<TokioRuntime, TcpConnector>(peers()));
    #[cfg(feature = "smol")]
    smol::block_on(check_capacity::<
        aioduct::runtime::SmolRuntime,
        aioduct::runtime::smol_rt::TcpConnector,
    >(peers()));
}

#[tokio::test]
async fn cross_origin_redirect_keeps_the_advertisement_on_its_source() {
    let peers = Peers::start(Version::HTTP_11).await;
    let client = peers
        .builder::<TokioRuntime, TcpConnector>()
        .build()
        .unwrap();
    let response = peers.get(&client, "/cross").await;
    assert_eq!(
        response.url().to_string(),
        format!("{}/destination", peers.target)
    );
    assert_eq!(response.text().await.unwrap(), "other origin");
    let next = peers.get(&client, "/next").await;
    assert_eq!(next.version(), Version::HTTP_3);
    assert_eq!(next.text().await.unwrap(), "/next");
    assert_eq!(
        (
            peers.tcp.requests(),
            peers.other.requests(),
            peers.quic.requests()
        ),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn digest_replay_uses_the_401_advertisement_and_applies_its_own_clear() {
    let peers = Peers::start(Version::HTTP_11).await;
    let client = peers
        .builder::<TokioRuntime, TcpConnector>()
        .digest_auth("user", aioduct_test_support::random_password())
        .build()
        .unwrap();
    let response = peers.get(&client, "/digest").await;
    assert_eq!(
        (response.status(), response.version()),
        (StatusCode::OK, Version::HTTP_3)
    );
    assert_eq!(response.text().await.unwrap(), "/digest");
    assert_eq!(
        peers.get(&client, "/next").await.text().await.unwrap(),
        "TCP"
    );
    assert_eq!((peers.tcp.requests(), peers.quic.requests()), (2, 1));
}

async fn check_cached_response(path: &str) {
    let peers = Peers::start(Version::HTTP_11).await;
    let client = peers
        .builder::<TokioRuntime, TcpConnector>()
        .cache(HttpCache::new())
        .build()
        .unwrap();
    // Both stored responses contain clear. The conditional request receives
    // a new advertisement before the final /fresh cache hit.
    for resource in ["/fresh", path, path, "/fresh"] {
        let response = peers.get(&client, resource).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[ALT_SVC], "clear");
        assert_eq!(response.text().await.unwrap(), "TCP");
    }
    let response = peers.get(&client, "/next").await;
    assert_eq!(response.version(), Version::HTTP_3);
    assert_eq!(response.text().await.unwrap(), "/next");
    assert_eq!((peers.tcp.requests(), peers.quic.requests()), (3, 1));
}

#[tokio::test]
async fn cache_revalidation_learns_from_the_304() {
    check_cached_response("/revalidate").await;
}

#[tokio::test]
async fn stale_if_error_learns_from_the_503() {
    check_cached_response("/stale").await;
}

#[tokio::test]
async fn h3_advertisement_age_counts_only_time_after_the_first_headers_write() {
    use aioduct_test_server::h3::h3_server_streaming_with_transport;
    use std::sync::Arc;
    // A held stream consumes all initial credit at the advertised service.
    // Only the placement of the 1.25 s delay changes between the two cases.
    for before_headers in [true, false] {
        let (quic, quic_root, alternatives) = h3_server_streaming(|_, mut stream| async move {
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        })
        .await;
        let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel();
        let finish = Arc::new(tokio::sync::Notify::new());
        let unblock = finish.clone();
        let redirect_arrived = Arc::new(tokio::sync::Notify::new());
        let arrived = redirect_arrived.clone();
        let release_redirect = Arc::new(tokio::sync::Notify::new());
        let release = release_redirect.clone();
        let mut transport = quinn::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.max_concurrent_bidi_streams(1u32.into());
        let delay = Duration::from_millis(1250);
        let (edge, edge_root, incoming) = h3_server_streaming_with_transport(
            Arc::new(transport),
            move |req, mut stream, conn| {
                let conn_tx = conn_tx.clone();
                let finish = finish.clone();
                let redirect_arrived = redirect_arrived.clone();
                let release_redirect = release_redirect.clone();
                async move {
                    if req.uri().path() == "/hold" {
                        conn_tx.send(conn).unwrap();
                        stream.send_response(Response::new(())).await.unwrap();
                        finish.notified().await;
                    } else {
                        assert_eq!(req.uri().path(), "/redirect");
                        if !before_headers {
                            redirect_arrived.notify_one();
                            release_redirect.notified().await;
                        }
                        stream
                            .send_response(
                                Response::builder()
                                    .status(302)
                                    .header(LOCATION, "/destination")
                                    .header(ALT_SVC, format!(r#"h3=":{}"; ma=1"#, quic.port()))
                                    .body(())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                    }
                    stream.finish().await.unwrap();
                }
            },
        )
        .await;
        let (origin, root, tcp) = tls_server_with(&[b"http/1.1"], move |req| async move {
            let mut resp = Response::builder();
            if req.uri().path() == "/seed" {
                resp = resp.header(ALT_SVC, format!(r#"h3=":{}"; ma=600"#, edge.port()));
            } else {
                assert_eq!(req.uri().path(), "/destination");
            }
            Ok(resp.body(Full::new(Bytes::new())).unwrap())
        })
        .await;
        let roots = [root, edge_root, quic_root].map(|cert| Certificate::from_der(cert.to_vec()));
        let client = aioduct::TokioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&roots))
            .alt_svc_h3(true)
            .unwrap()
            .http3_config(super::loopback_quic_config())
            .resolver(|request: aioduct::ResolveRequest| async move {
                Ok(vec![([127, 0, 0, 1], request.port).into()])
            })
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let get = |path| {
            client
                .get(&format!("https://localhost:{}{path}", origin.port()))
                .unwrap()
                .send()
        };
        get("/seed").await.unwrap().bytes().await.unwrap();
        let held = get("/hold").await.unwrap();
        let peer = conn_rx.recv().await.unwrap();
        let mut request = Box::pin(get("/redirect"));
        assert!(futures_util::poll!(&mut request).is_pending());
        if before_headers {
            tokio::time::pause();
            assert!(tokio::time::timeout(delay, &mut request).await.is_err());
            tokio::time::resume();
            assert_eq!(incoming.requests(), 1);
        }
        peer.set_max_concurrent_bi_streams(2u32.into());
        if !before_headers {
            tokio::select! {
                () = arrived.notified() => {}
                result = &mut request => panic!("redirect finished before server gate: {result:?}"),
            }
            tokio::time::pause();
            tokio::time::advance(delay).await;
            tokio::time::resume();
            release.notify_one();
        }
        let result = request.await.unwrap();
        let expected = if before_headers {
            Version::HTTP_3
        } else {
            Version::HTTP_11
        };
        assert_eq!(result.version(), expected);
        result.bytes().await.unwrap();
        assert_eq!(incoming.requests(), 2);
        assert_eq!(alternatives.requests(), usize::from(before_headers));
        assert_eq!(tcp.requests(), if before_headers { 1 } else { 2 });
        unblock.notify_one();
        held.bytes().await.unwrap();
    }
}
