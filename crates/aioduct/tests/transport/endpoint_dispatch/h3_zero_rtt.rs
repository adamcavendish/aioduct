//! Native HTTP/3 0-RTT accept, 425 Too Early recovery, and rejection recovery
//! contract across all three native runtimes (`tokio`, `smol`, and `compio`).

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{Certificate, EngineMode, Http3Config, HttpEngine, NoopObserver, RuntimeCompletion};
use aioduct_test_server::h3::{
    Code, Connection, Endpoint, ServerConnection, TransportConfig, server_config_with_cert,
    server_endpoint_with_zero_rtt,
};
use aioduct_test_server::tls::install_crypto_provider;
use bytes::Bytes;
use http::{Response, StatusCode, Version};

use super::peers;

mod contract {
    macro_rules! zero_rtt {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident) => {
            mod $name {
                mod http3 {
                    use aioduct::runtime::{$module, $runtime};
                    use aioduct::$mode;

                    #[test]
                    fn zero_rtt_accept_reject_and_425() {
                        super::super::super::check_zero_rtt::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    zero_rtt!(tokio, TokioRuntime, tokio_rt, SendMode);
    #[cfg(feature = "smol")]
    zero_rtt!(smol, SmolRuntime, smol_rt, SendMode);
    #[cfg(feature = "compio")]
    zero_rtt!(compio, CompioRuntime, compio_rt, LocalMode);
}

async fn accept_with_0rtt(endpoint: &Endpoint) -> (Connection, bool) {
    let incoming = endpoint.accept().await.unwrap();
    let connecting = incoming.accept().unwrap();
    match connecting.into_0rtt() {
        Ok((conn, accepted)) => {
            tokio::spawn(async move {
                let _ = accepted.await;
            });
            (conn, true)
        }
        Err(connecting) => (connecting.await.unwrap(), false),
    }
}

fn loopback_server_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    Arc::new(transport)
}

fn check_zero_rtt<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();
    let (endpoint, addr, cert_der, key_der) = server_rt.block_on(async {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ep, cert, key) =
            server_endpoint_with_zero_rtt(socket, loopback_server_transport(), u32::MAX);
        let addr = ep.local_addr().unwrap();
        (ep, addr, cert, key)
    });
    let cert_for_reject = cert_der.clone();

    let server_task = server_rt.spawn(async move {
        // Conn 1: 1-RTT warm-up to issue 0-RTT ticket + SETTINGS.
        let (conn1, z1) = accept_with_0rtt(&endpoint).await;
        assert!(!z1);
        let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
        let (_, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        while s1.recv_data().await.unwrap_or(None).is_some() {}
        s1.send_response(Response::new(())).await.unwrap();
        s1.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

        // Conn 2: 0-RTT accepted -> 425 Too Early -> automatic 1-RTT retry -> 200 OK.
        let (conn2, z2) = accept_with_0rtt(&endpoint).await;
        assert!(z2, "Conn 2 must accept 0-RTT");
        let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
        for (status, body) in [
            (StatusCode::TOO_EARLY, b"early-425".as_slice()),
            (StatusCode::OK, b"425-recovered".as_slice()),
        ] {
            let (_, mut s) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while s.recv_data().await.unwrap_or(None).is_some() {}
            s.send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
            s.send_data(Bytes::copy_from_slice(body)).await.unwrap();
            s.finish().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let reject_cfg =
            server_config_with_cert(cert_for_reject, key_der, loopback_server_transport(), 0);
        endpoint.set_server_config(Some(Arc::new(reject_cfg)));
        conn2.close(Code::H3_NO_ERROR.into(), b"reject");

        // Conn 3: 0-RTT rejected -> transparent 1-RTT recovery on same connection.
        let (conn3, z3) = accept_with_0rtt(&endpoint).await;
        assert!(!z3);
        let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
        let (_, mut s3) = h3_3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        while s3.recv_data().await.unwrap_or(None).is_some() {}
        s3.send_response(Response::new(())).await.unwrap();
        s3.send_data(Bytes::from_static(b"rejected-recovered"))
            .await
            .unwrap();
        s3.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3_3);
    });

    R::block_on(async {
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert_der.to_vec(),
            )]))
            .resolve("localhost", addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(10)))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let r1 = client.get(&url("/warm")).unwrap().send().await.unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        let _ = r1.bytes().await.unwrap();
        R::sleep(Duration::from_millis(120)).await;

        let r2 = client.get(&url("/425")).unwrap().send().await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.version(), Version::HTTP_3);
        assert!(r2.tls_info().is_some());
        assert_eq!(r2.text().await.unwrap(), "425-recovered");
        R::sleep(Duration::from_millis(120)).await;

        let r3 = client.get(&url("/rej")).unwrap().send().await.unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.version(), Version::HTTP_3);
        assert!(r3.tls_info().is_some());
        assert_eq!(r3.text().await.unwrap(), "rejected-recovered");
    })
    .unwrap();

    server_rt.block_on(server_task).unwrap();
}
