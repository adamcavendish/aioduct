use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use tokio::net::UnixListener;

use crate::HttpEngineSend;
use crate::runtime::tokio_rt::TokioIo;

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
    let client = HttpEngineSend::<SmolRuntime, TcpConnector>::builder()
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

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn unix_route_wins_over_an_advertised_or_already_pooled_h3_service() {
    use crate::runtime::{TokioRuntime, tokio_rt::TcpConnector};
    use crate::tls::{Certificate, RustlsConnector};
    use futures_util::future::BoxFuture;
    use std::{io, net::SocketAddr, sync::Arc};

    let (quic, cert, counter) = aioduct_test_server::h3::h3_server().await;
    let dns = Arc::new(AtomicUsize::new(0));
    let builder = || {
        let lookups = dns.clone();
        HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .resolver(
                move |_: &str, port| -> BoxFuture<'static, io::Result<SocketAddr>> {
                    lookups.fetch_add(1, Ordering::Relaxed);
                    Box::pin(async move { Ok(([127, 0, 0, 1], port).into()) })
                },
            )
            .alt_svc_h3(true)
            .unwrap()
            .timeout(Duration::from_secs(3))
    };
    let engine = builder().build().unwrap();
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
    // Share the real warmed pool, then switch this test client to fixed Unix routing.
    let mut unix = engine.clone();
    let mut peer = UnixPeer::start(&["/preferred", "/cached", "/redirect", "/local", "/next"]);
    unix.core.unix_socket = Some(peer.path.clone());
    unix.core.prefer_h3 = true;
    let response = unix
        .get(&format!("{url}/preferred"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "Unix");
    unix.core.prefer_h3 = false;
    let mut advertisement = http::HeaderMap::new();
    advertisement.insert(
        http::header::ALT_SVC,
        format!(r#"h3=":{}""#, quic.port()).parse().unwrap(),
    );
    engine.core.cache_alt_svc(
        &url.parse().unwrap(),
        &advertisement,
        std::time::Duration::ZERO,
    );
    let cached = unix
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
