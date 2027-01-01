//! Native HTTP/3 balanced rejection contract across all three native runtimes.
use std::net::UdpSocket;
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{
    AddressFamily, AioductError, Certificate, EndpointEventKind, EndpointIdentity,
    EndpointIsolationReason, EngineMode, Http3Config, HttpEngine, NoEndpointsReason, NoopObserver,
    RuntimeCompletion, TransportKind,
};
use aioduct_test_server::h3::{
    Code, h3_server, h3_server_on_socket, h3_server_streaming_on_socket,
};
use bytes::Bytes;
use http::{Response, StatusCode, Version};

use super::observation::Trace;
use super::peers;

mod contract {
    macro_rules! rejection {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident) => {
            mod $name {
                mod http3 {
                    use aioduct::runtime::{$module, $runtime};
                    use aioduct::$mode;

                    #[test]
                    fn untrusted_quic_server_is_isolated_after_one_handshake() {
                        super::super::super::check_isolation::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn rejection_prefers_another_member() {
                        super::super::super::check_rejection::<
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
    rejection!(tokio, TokioRuntime, tokio_rt, SendMode);
    #[cfg(feature = "smol")]
    rejection!(smol, SmolRuntime, smol_rt, SendMode);
    #[cfg(feature = "compio")]
    rejection!(compio, CompioRuntime, compio_rt, LocalMode);
}

fn check_rejection<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, Trace>,
{
    let server = peers();
    for warm in [false, true] {
        let (a, cert_a, first, b, cert_b, second) = server.block_on(async {
            let (a, cert_a, first) = h3_server_streaming_on_socket(
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                |req, mut stream| async move {
                    if req.uri().path() == "/refuse" {
                        stream.stop_sending(Code::H3_REQUEST_REJECTED);
                        stream.stop_stream(Code::H3_REQUEST_REJECTED);
                    } else {
                        stream.send_response(Response::new(())).await.unwrap();
                        stream
                            .send_data(Bytes::from_static(b"sibling"))
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                    }
                },
            )
            .await;
            let (b, cert_b, second) =
                h3_server_on_socket(UdpSocket::bind("[::1]:0").unwrap(), |_, body| {
                    (StatusCode::OK, body)
                })
                .await;
            (a, cert_a, first, b, cert_b, second)
        });
        R::block_on(async {
            let trace = Trace::default();
            let client = HttpEngine::<R, C, NoopObserver, M>::builder()
                .observer(trace.clone())
                .tls(RustlsConnector::with_extra_roots(&[
                    Certificate::from_der(cert_a.to_vec()),
                    Certificate::from_der(cert_b.to_vec()),
                ]))
                .http3(aioduct::Http3Mode::Strict)
                .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(25)))
                .resolve_to_addrs("localhost", &[a, b])
                .client_side_load_balancing(Default::default())
                .address_family(AddressFamily::PreferIpv4)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let base = format!("https://localhost:{}", a.port());
            let sibling = if warm {
                let response = client
                    .get(&format!("{base}/warm"))
                    .unwrap()
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.remote_addr(), Some(a));
                Some(response)
            } else {
                None
            };
            let response = client
                .post(&format!("{base}/refuse"))
                .unwrap()
                .body("payload")
                .send()
                .await
                .unwrap();
            assert_eq!(response.remote_addr(), Some(b));
            assert_eq!(response.text().await.unwrap(), "payload");
            assert_eq!(first.requests(), usize::from(warm) + 1);
            assert_eq!(second.requests(), 1);
            assert_eq!(first.connections(), 1);
            if let Some(sibling) = sibling {
                assert_eq!(sibling.text().await.unwrap(), "sibling");
            }
            assert_eq!(client.pool_stats().checkout_hits, usize::from(warm) as u64);
            trace.check_retry(a, b, warm, None, TransportKind::Quic);
        })
        .unwrap();
    }
}

fn check_isolation<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, Trace>,
{
    let server = peers();
    let (addr, _, peer) = server.block_on(h3_server());
    R::block_on(async {
        let trace = Trace::default();
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .observer(trace.clone())
            .tls(RustlsConnector::with_webpki_roots())
            .http3(aioduct::Http3Mode::Strict)
            .resolve("localhost", addr)
            .client_side_load_balancing(Default::default())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let get = || {
            client
                .get("https://localhost/")
                .unwrap()
                .version(Version::HTTP_3)
                .send()
        };
        let error = get().await.unwrap_err();
        assert_eq!(error.remote_addr(), Some(addr), "{error:?}");
        let error = get().await.unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::AllIsolated,
                }
            ),
            "{error:?}"
        );
        assert_eq!(peer.requests(), 0);
        let endpoint = EndpointIdentity {
            address: addr,
            generation: 1,
        };
        assert_eq!(
            trace.endpoints("https://localhost:443"),
            [
                EndpointEventKind::MemberAdded(endpoint),
                EndpointEventKind::Isolated {
                    endpoint,
                    transport: TransportKind::Quic,
                    reason: EndpointIsolationReason::Identity,
                }
            ]
        );
    })
    .unwrap();
}
