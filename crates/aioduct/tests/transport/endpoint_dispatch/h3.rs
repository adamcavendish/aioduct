//! Drive real DNS publications while a public HTTP/3 request holds a stream
//! across all three native runtimes.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{
    AioductError, Certificate, EngineMode, Http3Config, HttpEngine, NoopObserver,
    RuntimeCompletion, SseEvent,
};
use aioduct_test_server::h3::{
    TransportConfig, h3_server_streaming_with_transport, h3_server_with,
};
use aioduct_test_server::tls::tls_server_with;
use bytes::Bytes;
use futures_util::future::join;
use futures_util::{FutureExt, poll};
use http::header::ALT_SVC;
use http::{Response, StatusCode};
use http_body_util::Full;
use smol::channel;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use super::{answers, peers, pending_answers, policy};

pub(super) async fn with_timeout<R, F>(duration: Duration, future: F) -> F::Output
where
    R: RuntimeCompletion,
    F: std::future::Future,
{
    let mut future = std::pin::pin!(future);
    let mut timer = std::pin::pin!(R::sleep(duration));
    futures_util::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(cx) {
            return std::task::Poll::Ready(out);
        }
        if timer.as_mut().poll(cx).is_ready() {
            panic!("operation timed out after {duration:?}");
        }
        std::task::Poll::Pending
    })
    .await
}

pub(super) struct SilentUdpSink {
    addr: SocketAddr,
    packets: channel::Receiver<usize>,
    task: tokio::task::JoinHandle<()>,
}

impl SilentUdpSink {
    pub(super) fn spawn() -> Self {
        let socket = peers().block_on(async { UdpSocket::bind("127.0.0.1:0").await.unwrap() });
        Self::from_socket(socket)
    }

    pub(super) fn from_socket(socket: UdpSocket) -> Self {
        let addr = socket.local_addr().unwrap();
        let (tx, rx) = channel::unbounded();
        let task = peers().spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok(size) = socket.recv(&mut buf).await {
                if tx.send(size).await.is_err() {
                    break;
                }
            }
        });
        Self {
            addr,
            packets: rx,
            task,
        }
    }

    pub(super) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(super) async fn recv(&self) -> usize {
        self.packets.recv().await.unwrap()
    }

    pub(super) fn drain(&self) {
        while self.packets.try_recv().is_ok() {}
    }
}

impl Drop for SilentUdpSink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

mod contract {
    macro_rules! h3_discovery_contract {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident) => {
            mod $name {
                mod http3 {
                    use std::time::Duration;

                    use aioduct::runtime::{$module, $runtime};
                    use aioduct::$mode;

                    #[test]
                    fn managed_h3_discovery_timeout_does_not_restart_the_connect_budget() {
                        super::super::super::check_discovery_timeout_budget::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn managed_h3_replaces_a_withdrawn_handshake_at_capacity_without_queueing() {
                        super::super::super::check_replace_handshake::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >(Duration::ZERO);
                    }

                    #[test]
                    fn managed_h3_pool_wait_ends_before_a_withdrawn_handshake() {
                        super::super::super::check_replace_handshake::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >(Duration::from_millis(200));
                    }

                    #[test]
                    fn managed_h3_withdrawal_drains_sse_and_readdition_needs_a_new_connection() {
                        super::super::super::check_withdrawal_drains_sse::<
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
    h3_discovery_contract!(tokio, TokioRuntime, tokio_rt, SendMode);
    #[cfg(feature = "smol")]
    h3_discovery_contract!(smol, SmolRuntime, smol_rt, SendMode);
    #[cfg(feature = "compio")]
    h3_discovery_contract!(compio, CompioRuntime, compio_rt, LocalMode);
}

fn check_discovery_timeout_budget<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let (addr, cert, peer) = peers().block_on(async {
        tls_server_with(&[b"h2"], |_| async {
            Ok(Response::builder()
                .header(ALT_SVC, r#"h3=":443""#)
                .body(Full::new(Bytes::new()))
                .unwrap())
        })
        .await
    });
    R::block_on(async {
        let (resolver, _updates) = pending_answers();
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .resolver(resolver)
            .client_side_load_balancing(policy())
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .http3(aioduct::Http3Mode::AltSvc)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let get = || client.get("https://localhost/").unwrap();
        // Advertise a direct upgrade without populating the DNS view.
        get()
            .force_addr(addr)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        // Only the first acquisition fits. Restarting discovery on TCP would
        // run into the overall request timeout instead of the connect timeout.
        let error = get()
            .connect_timeout(Duration::from_millis(200))
            .timeout(Duration::from_millis(450))
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                AioductError::ConnectTimeout
            ),
            "{error:?}"
        );
        assert_eq!(peer.requests(), 1);
        assert_eq!(client.pool_stats().waiters, 0);
    })
    .unwrap();
}

fn check_replace_handshake<R, C, M>(wait: Duration)
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let silent = SilentUdpSink::spawn();
    let (b, cert, peer) =
        peers().block_on(async { h3_server_with(|_, body| (StatusCode::OK, body)).await });
    R::block_on(async {
        let (resolver, updates) = answers(&[silent.addr()]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .resolver(resolver)
            .client_side_load_balancing(policy())
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(10)))
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(wait)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        let mut send = pin!(
            client
                .post("https://localhost/upload")
                .unwrap()
                .body("once")
                .send()
        );
        if !wait.is_zero() {
            // Occupy the only slot until the POST has entered the FIFO.
            let mut held = pin!(client.get("https://localhost/hold").unwrap().send().fuse());
            let mut packet = pin!(silent.recv().fuse());
            futures_util::select_biased! {
                size = packet => assert!(size > 0),
                result = held => panic!("expected a pending dial, got {result:?}"),
            }
            assert!(poll!(send.as_mut()).is_pending());
            assert_eq!(client.pool_stats().waiters, 1);
        }
        let replace = async {
            updates.published.recv().await.unwrap();
            // The cancelled holder can still have datagrams in flight. Wait
            // for the POST to claim its own slot before crossing the old deadline.
            loop {
                assert!(silent.recv().await > 0);
                if client.pool_stats().waiters == 0 {
                    break;
                }
            }
            if !wait.is_zero() {
                R::sleep(wait + Duration::from_millis(50)).await;
            }
            assert_eq!(client.pool_stats().connections, 1);
            updates.replace(&[b]).await;
        };
        let (result, ()) = with_timeout::<R, _>(Duration::from_secs(7), join(send, replace)).await;
        let response = result.unwrap();
        assert_eq!(response.remote_addr(), Some(b));
        assert_eq!(response.text().await.unwrap(), "once");
        assert_eq!((peer.connections(), peer.requests()), (1, 1));
        assert_eq!(client.pool_stats().connections, 1);
    })
    .unwrap();
}

fn check_withdrawal_drains_sse<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    for cap in [0, 1] {
        let release = Arc::new(Notify::new());
        let held = release.clone();
        let (a, cert_a, first, b, cert_b, second) = peers().block_on(async {
            let mut transport = TransportConfig::default();
            transport.max_concurrent_bidi_streams(1u32.into());
            transport.initial_rtt(Duration::from_millis(10));
            let (a, cert_a, first) = h3_server_streaming_with_transport(
                Arc::new(transport),
                move |request, mut stream, _| {
                    let held = held.clone();
                    async move {
                        let response = Response::builder()
                            .header("content-type", "text/event-stream")
                            .body(())
                            .unwrap();
                        stream.send_response(response).await.unwrap();
                        if request.uri().path() == "/events" {
                            stream
                                .send_data(Bytes::from_static(b"data: before\n\n"))
                                .await
                                .unwrap();
                            held.notified().await;
                        }
                        stream
                            .send_data(Bytes::from_static(b"data: after\n\n"))
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                    }
                },
            )
            .await;
            let (b, cert_b, second) = h3_server_with(|req, _| {
                assert_eq!(req.uri().authority().unwrap(), "localhost");
                (StatusCode::OK, Bytes::from_static(b"B"))
            })
            .await;
            (a, cert_a, first, b, cert_b, second)
        });
        R::block_on(with_timeout::<R, _>(Duration::from_secs(8), async {
            let (resolver, updates) = answers(&[a]);
            let client = HttpEngine::<R, C, NoopObserver, M>::builder()
                .resolver(resolver)
                .client_side_load_balancing(policy())
                .tls(RustlsConnector::with_extra_roots(&[
                    Certificate::from_der(cert_a.to_vec()),
                    Certificate::from_der(cert_b.to_vec()),
                ]))
                .http3(aioduct::Http3Mode::Strict)
                .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(10)))
                .pool_max_connections_per_key(cap)
                .pool_connection_wait_timeout(Duration::from_secs(4))
                .build()
                .unwrap();

            let response = client
                .get("https://localhost/events")
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(response.remote_addr(), Some(a));
            let mut events = response.into_sse_stream();
            assert!(
                matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "before")
            );
            updates.published.recv().await.unwrap();
            // A second claim can wait for the peer's MAX_STREAMS frame. Withdrawal
            // must allow both it and the stream currently holding the credit to finish.
            let mut claimed = pin!(client.get("https://localhost/claimed").unwrap().send());
            assert!(poll!(claimed.as_mut()).is_pending());
            assert_eq!(client.pool_stats().in_flight_requests, 2);
            assert_eq!(first.requests(), 1);
            if cap == 0 {
                updates.replace(&[a, b]).await;
                // A has local admission credit, but B has no active requests.
                for _ in 0..3 {
                    let response = client
                        .get("https://localhost/short")
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.text().await.unwrap(), "B");
                }
            }
            updates.replace(&[b]).await;
            let request = client.get("https://localhost/next").unwrap().send();
            let mut finish_claims = async || {
                release.notify_one();
                assert!(
                    matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "after")
                );
                assert!(events.next().await.is_none());
                let response = claimed.as_mut().await.unwrap();
                assert_eq!(response.remote_addr(), Some(a));
                response.bytes().await.unwrap();
            };
            let finish = async {
                if cap == 1 {
                    while client.pool_stats().waiters != 1 {
                        R::sleep(Duration::from_millis(1)).await;
                    }
                    assert_eq!(second.connections(), 0);
                    assert_eq!(client.pool_stats().connections, 1);
                    finish_claims().await;
                }
            };
            let (response, ()) = join(request, finish).await;
            let response = response.unwrap();
            assert_eq!(response.remote_addr(), Some(b));
            assert_eq!(response.text().await.unwrap(), "B");
            assert_eq!(second.connections(), 1);
            assert_eq!(first.requests(), if cap == 1 { 2 } else { 1 });

            updates.replace(&[a]).await;
            let response = client
                .get("https://localhost/new")
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(response.remote_addr(), Some(a));
            assert_eq!(response.text().await.unwrap(), "data: after\n\n");
            assert_eq!(first.connections(), 2);
            if cap == 0 {
                finish_claims().await;
            }
            assert_eq!((first.connections(), first.requests()), (2, 3));
            assert_eq!(second.requests(), if cap == 0 { 4 } else { 1 });
        }))
        .unwrap();
    }
}
