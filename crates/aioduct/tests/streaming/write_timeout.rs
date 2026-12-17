use std::task::Poll;
use std::time::Duration;

use aioduct::{AioductError, RuntimeCompletion};
use aioduct_test_server::{h1, h2};
use bytes::Bytes;
use http::Version;
use http_body_util::StreamBody;
use hyper::body::Frame;

#[derive(Clone, Copy)]
enum Upload {
    StalledPeer,
    StalledSource,
    Complete,
}

fn body(upload: Upload) -> aioduct::body::StreamingBody {
    let chunk = Bytes::from(vec![1; 64 * 1024]);
    let mut polls = 0;
    let stream = futures_util::stream::poll_fn(move |_| {
        polls += 1;
        match upload {
            Upload::StalledPeer => {
                assert!(polls < 1024, "peer accepted 64 MiB without backpressure");
                Poll::Ready(Some(Ok::<_, std::convert::Infallible>(Frame::data(
                    chunk.clone(),
                ))))
            }
            _ if polls == 1 => Poll::Ready(Some(Ok(Frame::data(chunk.slice(..1024))))),
            Upload::StalledSource => Poll::Pending,
            Upload::Complete => Poll::Ready(None),
        }
    });
    aioduct::body::StreamingBody::new(StreamBody::new(stream))
}

fn check(version: Version, upload: Upload, send: impl FnOnce(String) -> AioductError) {
    // Keep the incoming body alive without consuming it or sending headers.
    let hold = |request| async move {
        let _hold = request;
        std::future::pending::<
            Result<http::Response<http_body_util::Full<Bytes>>, std::convert::Infallible>,
        >()
        .await
    };
    static SERVER: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    let server = SERVER.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    });
    let (addr, counter) = if version == Version::HTTP_2 {
        server.block_on(h2::h2_server_with(hold))
    } else {
        server.block_on(h1::h1_server_with(hold))
    };
    let error = send(format!("http://{addr}/"));
    assert_eq!(counter.requests(), 1);
    match upload {
        Upload::Complete => assert!(
            matches!(error.inner().unwrap_or(&error), AioductError::Timeout),
            "{error:?}"
        ),
        _ => assert!(error.is_write_timeout(), "{error:?}"),
    }
}

// The native request builders expose streaming and h2c on their concrete types.
macro_rules! cases {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            use super::{Duration, RuntimeCompletion, Upload, Version, body, check};
            use aioduct::runtime::$runtime;
            use aioduct::$client;

            fn run(version: Version, upload: Upload) {
                check(version, upload, move |url| {
                    $runtime::block_on(async {
                        let client = $client::new();
                        let (timeout, write_timeout) = match upload {
                            Upload::Complete => {
                                (Duration::from_millis(120), Duration::from_millis(40))
                            }
                            Upload::StalledPeer | Upload::StalledSource => {
                                (Duration::from_millis(500), Duration::from_millis(45))
                            }
                        };
                        let request = client
                            .post(&url)
                            .unwrap()
                            .body_stream(body(upload))
                            .timeout(timeout)
                            .write_timeout(write_timeout);
                        let request = if version == Version::HTTP_2 {
                            request.h2c_prior_knowledge()
                        } else {
                            request
                        };
                        request.send().await.unwrap_err()
                    })
                    .unwrap()
                });
            }

            #[test]
            fn h1_stalled_peer() {
                run(Version::HTTP_11, Upload::StalledPeer);
            }
            #[test]
            fn h2_stalled_peer() {
                run(Version::HTTP_2, Upload::StalledPeer);
            }
            #[test]
            fn h1_stalled_source() {
                run(Version::HTTP_11, Upload::StalledSource);
            }
            #[test]
            fn h2_stalled_source() {
                run(Version::HTTP_2, Upload::StalledSource);
            }
            #[test]
            fn h1_waiting_for_headers() {
                run(Version::HTTP_11, Upload::Complete);
            }
            #[test]
            fn h2_waiting_for_headers() {
                run(Version::HTTP_2, Upload::Complete);
            }
        }
    };
}

#[cfg(feature = "tokio")]
cases!(tokio_client, TokioRuntime, TokioClient);
#[cfg(feature = "smol")]
cases!(smol_client, SmolRuntime, SmolClient);
#[cfg(feature = "compio")]
cases!(compio_client, CompioRuntime, CompioClient);
