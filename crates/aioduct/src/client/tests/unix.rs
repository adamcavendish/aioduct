use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct_test_server::TokioIo;
use bytes::Bytes;
use http_body_util::Full;
use tokio::net::UnixListener;

use crate::HttpEngine;

struct UnixPeer {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl UnixPeer {
    fn start(paths: &'static [&'static str]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "aioduct-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        let listener = UnixListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            for &path in paths {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |req: http::Request<hyper::body::Incoming>| async move {
                        assert_eq!(req.uri().path(), path);
                        let mut response =
                            http::Response::builder().header(http::header::CONNECTION, "close");
                        if path == "/redirect" {
                            response = response
                                .status(302)
                                .header(http::header::LOCATION, "/local")
                                .header(http::header::ALT_SVC, r#"h3=":4433""#);
                        }
                        Ok::<_, std::convert::Infallible>(
                            response
                                .body(Full::new(Bytes::from_static(b"Unix")))
                                .unwrap(),
                        )
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        });
        Self { path, task }
    }
}

impl Drop for UnixPeer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_unix_dial_inside_tokio_releases_the_only_connection_slot() {
    use crate::runtime::{SmolRuntime, smol_rt::TcpConnector};
    let mut peer = UnixPeer::start(&["/first", "/second"]);
    let client = HttpEngine::<SmolRuntime, TcpConnector>::builder()
        .unix_socket(&peer.path)
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    for path in ["first", "second"] {
        let response = client
            .get(&format!("http://socket.test/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "Unix");
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.pool_stats().connections != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Unix dial did not return its physical slot");
    }
    (&mut peer.task).await.unwrap();
}

#[cfg(all(
    any(feature = "tokio", feature = "smol"),
    feature = "http3",
    feature = "rustls"
))]
#[tokio::test]
async fn unix_route_wins_over_an_advertised_or_already_pooled_h3_service() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
    use crate::tls::{Certificate, RustlsConnector};
    use std::sync::Arc;

    let (quic, cert, counter) = aioduct_test_server::h3::h3_server().await;
    let dns = Arc::new(AtomicUsize::new(0));
    let builder = || {
        let lookups = dns.clone();
        HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .resolver(move |request: crate::ResolveRequest| {
                lookups.fetch_add(1, Ordering::Relaxed);
                async move { Ok(vec![([127, 0, 0, 1], request.port).into()]) }
            })
            .http3(crate::Http3Mode::AltSvc)
            .timeout(Duration::from_secs(3))
    };
    let mut engine = builder().build().unwrap();
    let url = format!("https://localhost:{}", quic.port());
    let warm = engine
        .get(&url)
        .unwrap()
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap();
    assert_eq!(warm.version(), http::Version::HTTP_3);
    warm.bytes().await.unwrap();
    let baseline = dns.load(Ordering::Relaxed);
    // Switch this test client (with its real warmed pool) to fixed Unix routing.
    let mut peer = UnixPeer::start(&["/preferred", "/cached", "/redirect", "/local", "/next"]);
    engine.inner_mut().core.unix_socket = Some(peer.path.clone());
    engine.inner_mut().core.h3_mode = crate::http3::Http3Mode::Strict;
    let response = engine
        .get(&format!("{url}/preferred"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "Unix");
    engine.inner_mut().core.h3_mode = crate::http3::Http3Mode::AltSvc;
    let mut advertisement = http::HeaderMap::new();
    advertisement.insert(
        http::header::ALT_SVC,
        format!(r#"h3=":{}""#, quic.port()).parse().unwrap(),
    );
    engine.inner.core.cache_alt_svc(
        &url.parse().unwrap(),
        &advertisement,
        std::time::Duration::ZERO,
    );
    let cached = engine
        .get(&format!("{url}/cached"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(cached.text().await.unwrap(), "Unix");
    let unix = builder().unix_socket(&peer.path).build().unwrap();
    for path in ["redirect", "next"] {
        let response = unix
            .get(&format!("{url}/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "Unix");
    }
    (&mut peer.task).await.unwrap();
    assert_eq!(dns.load(Ordering::Relaxed), baseline);
    assert_eq!((counter.connections(), counter.requests()), (1, 1));
}
