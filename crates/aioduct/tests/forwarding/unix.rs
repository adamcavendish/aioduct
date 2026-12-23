use std::io::ErrorKind;
use std::os::unix::net::UnixListener;
use std::time::Duration;

use aioduct::runtime::{ConnectorSend, RuntimePoll};
use aioduct::{AioductError, HttpEngine};
use bytes::Bytes;
use http_body_util::Full;

use super::common::valid_forward_request;

fn reject_adaptive_h2c_before_dial<R: RuntimePoll, C: ConnectorSend + Default>() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peer.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    R::block_on(async {
        let client = HttpEngine::<R, C>::builder()
            .unix_socket(&path)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let url = "http://socket.test/";
        let error = client
            .post(url)
            .unwrap()
            .adaptive_h2c(true)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(error.inner(), Some(AioductError::Unsupported(_))),
            "{error:?}"
        );

        // A Unix socket is cleartext even when the upstream URI says HTTPS.
        let https = "https://socket.test/";
        for (upstream, from_request) in [(url, true), (url, false), (https, true), (https, false)] {
            let request = client
                .post(url)
                .unwrap()
                .adaptive_h2c(from_request)
                .build()
                .unwrap()
                .map(|_| Full::new(Bytes::from_static(b"once")));
            let forward = client
                .forward(valid_forward_request(request))
                .upstream(upstream);
            let forward = if from_request {
                forward
            } else {
                forward.adaptive_h2c()
            };
            let error = forward.send().await.unwrap_err();
            assert!(matches!(error, AioductError::Unsupported(_)), "{error:?}");
        }
    })
    .unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_unix_rejects_adaptive_h2c_before_dial() {
    reject_adaptive_h2c_before_dial::<
        aioduct::runtime::TokioRuntime,
        aioduct::runtime::tokio_rt::TcpConnector,
    >();
}

#[cfg(feature = "smol")]
#[test]
fn smol_unix_rejects_adaptive_h2c_before_dial() {
    reject_adaptive_h2c_before_dial::<
        aioduct::runtime::SmolRuntime,
        aioduct::runtime::smol_rt::TcpConnector,
    >();
}
