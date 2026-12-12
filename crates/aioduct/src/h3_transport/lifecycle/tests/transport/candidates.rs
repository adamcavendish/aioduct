use super::*;
use std::sync::Weak;
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SocketEvent {
    Bound(SocketAddr),
    Released(SocketAddr),
}

#[derive(Debug)]
pub(super) struct SocketRelease {
    addr: SocketAddr,
    native: Weak<dyn AsyncUdpSocket>,
    events: Arc<Mutex<Vec<SocketEvent>>>,
}

impl SocketRelease {
    pub(super) fn new(
        addr: SocketAddr,
        native: &Arc<dyn AsyncUdpSocket>,
        events: Arc<Mutex<Vec<SocketEvent>>>,
    ) -> Self {
        events.lock().unwrap().push(SocketEvent::Bound(addr));
        Self {
            addr,
            native: Arc::downgrade(native),
            events,
        }
    }
}

impl Drop for SocketRelease {
    fn drop(&mut self) {
        if self.native.strong_count() == 0 {
            self.events
                .lock()
                .unwrap()
                .push(SocketEvent::Released(self.addr));
        }
    }
}

fn observe_sockets(client: &mut crate::TokioClient) -> Arc<ControlledRuntime> {
    let runtime = ControlledRuntime::new(Arc::new(quinn::TokioRuntime), usize::MAX);
    let Some(crate::h3_transport::Endpoints::Exclusive(config)) = &mut client.core.h3_endpoint
    else {
        panic!("expected a finite physical cap");
    };
    config.runtime = runtime.clone();
    runtime
}

async fn first_packet(
    ingress: &UdpSocket,
    buf: &mut [u8],
    runtime: &ControlledRuntime,
    index: usize,
) -> (usize, SocketAddr) {
    loop {
        let (len, from) = ingress.recv_from(buf).await.unwrap();
        if runtime.sockets.lock().unwrap().get(index) == Some(&SocketEvent::Bound(from)) {
            return (len, from);
        }
    }
}

// The fresh request shares the capacity key and goes directly to the peer.
struct DialAddresses {
    first: Mutex<Option<Vec<SocketAddr>>>,
    fresh: SocketAddr,
}

impl crate::Resolve for DialAddresses {
    fn resolve(
        &self,
        _: &str,
        _: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        Box::pin(std::future::ready(Ok(self.fresh)))
    }

    fn resolve_all(
        &self,
        _: &str,
        _: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let addrs = self
            .first
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| vec![self.fresh]);
        Box::pin(std::future::ready(Ok(addrs)))
    }
}

async fn relay(socket: UdpSocket, client: SocketAddr, first: &[u8], server: SocketAddr) {
    socket.send_to(first, server).await.unwrap();
    let mut packet = vec![0; 65536];
    loop {
        let (len, from) = socket.recv_from(&mut packet).await.unwrap();
        let to = if from == server {
            client
        } else if from == client {
            server
        } else {
            continue;
        };
        socket.send_to(&packet[..len], to).await.unwrap();
    }
}

#[tokio::test]
async fn third_dial_waits_for_loser_socket_while_winner_keeps_streaming() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let finish = Arc::new(tokio::sync::Notify::new());
        let release = finish.clone();
        let (server, _, count) =
            aioduct_test_server::h3::h3_server_streaming(move |request, mut stream| {
                let release = release.clone();
                async move {
                    stream.send_response(http::Response::new(())).await.unwrap();
                    if request.uri().path() == "/winner" {
                        stream.send_data(Bytes::from_static(b"one")).await.unwrap();
                        release.notified().await;
                        stream.send_data(Bytes::from_static(b"two")).await.unwrap();
                    }
                    stream.finish().await.unwrap();
                }
            })
            .await;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = crate::TokioClient::builder()
            .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(25)))
            .resolver(DialAddresses {
                first: Mutex::new(Some(vec![a.local_addr().unwrap(), b.local_addr().unwrap()])),
                fresh: server,
            })
            .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(true)
            .unwrap()
            .local_address(server.ip())
            .pool_max_connections_per_key(2)
            .pool_connection_wait_timeout(Duration::from_secs(10))
            .no_connection_reuse()
            .build()
            .unwrap();
        let runtime = observe_sockets(&mut client);
        let first_client = client.clone();
        let winner = tokio::spawn(async move {
            first_client
                .get("https://candidates.test/winner")
                .unwrap()
                .send()
                .await
        });
        let mut initial = vec![0; 65536];
        let (len, a_addr) = first_packet(&a, &mut initial, &runtime, 0).await;
        let (_, b_addr) = first_packet(&b, &mut [0; 2048], &runtime, 1).await;
        assert_ne!(a_addr.port(), b_addr.port());
        let mut fresh = Box::pin(async move {
            client
                .get("https://candidates.test/fresh")
                .unwrap()
                .send()
                .await
        });
        assert!(futures_util::poll!(&mut fresh).is_pending());
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut fresh).await.is_err());
        let fresh = tokio::spawn(fresh);
        assert_eq!(*runtime.sockets.lock().unwrap(), [SocketEvent::Bound(a_addr), SocketEvent::Bound(b_addr)]);
        let a_relay = tokio::spawn(async move { relay(a, a_addr, &initial[..len], server).await });
        let mut body = winner.await.unwrap().unwrap().into_bytes_stream();
        assert_eq!(body.next().await.unwrap().unwrap(), b"one"[..]);
        let response = fresh.await.unwrap().unwrap();
        // C connects directly to the peer. Check B's own socket at C's bind,
        // even when the kernel immediately reuses B's ephemeral port.
        assert!(matches!(runtime.sockets.lock().unwrap().as_slice(),
            [SocketEvent::Bound(a), SocketEvent::Bound(b), SocketEvent::Released(released), SocketEvent::Bound(_), ..]
            if *a == a_addr && *b == b_addr && *released == b_addr));
        assert_eq!(response.version(), http::Version::HTTP_3);
        assert_eq!(response.status(), http::StatusCode::OK);
        finish.notify_one();
        assert_eq!(body.next().await.unwrap().unwrap(), b"two"[..]);
        assert!(body.next().await.is_none());
        assert_eq!(count.requests(), 2);
        assert_eq!(count.connections(), 2);
        a_relay.abort();
    })
    .await
    .expect("two-slot recovery timed out");
}

async fn cancel_dial_at_cap_one(already_waiting: bool) {
    tokio::time::timeout(Duration::from_secs(12), async {
        let (server, _, count) = aioduct_test_server::h3::h3_server().await;
        let stalled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = crate::TokioClient::builder()
            .local_address(server.ip())
            .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(25)))
            .resolver(DialAddresses {
                first: Mutex::new(Some(vec![stalled.local_addr().unwrap()])),
                fresh: server,
            })
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(10))
            .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(true)
            .unwrap()
            .build()
            .unwrap();
        let runtime = observe_sockets(&mut client);
        let mut request = Box::pin(
            client
                .get("https://candidates.test/abandon")
                .unwrap()
                .send(),
        );
        let mut initial = vec![0; 65536];
        let (len, old_addr) = tokio::select! {
            result = &mut request => panic!("stalled candidate returned {result:?}"),
            result = first_packet(&stalled, &mut initial, &runtime, 0) => result,
        };
        let mut fresh = std::pin::pin!(client.get("https://candidates.test/fresh").unwrap().send());
        if already_waiting {
            assert!(futures_util::poll!(&mut fresh).is_pending());
        }
        drop(request);
        // A queued caller may eventually reuse the first handshake or start a fresh one.
        let response = tokio::select! {
            () = relay(stalled, old_addr, &initial[..len], server), if already_waiting => unreachable!(),
            result = &mut fresh => result.unwrap(),
        };
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.version(), http::Version::HTTP_3);
        assert_eq!(count.requests(), 1);
        let events = runtime.sockets.lock().unwrap();
        match events.as_slice() {
            [SocketEvent::Bound(old), SocketEvent::Released(gone), SocketEvent::Bound(_), ..] => {
                assert_eq!((*old, *gone), (old_addr, old_addr));
            }
            [SocketEvent::Bound(old)] if already_waiting => assert_eq!(*old, old_addr),
            other => panic!("unexpected candidate lifetimes {other:?}"),
        }
    })
    .await
    .expect("fresh request did not recover the cancelled dial's slot");
}

#[tokio::test]
async fn cancelled_last_caller_releases_its_single_slot_for_a_fresh_request() {
    cancel_dial_at_cap_one(false).await;
}

#[tokio::test]
async fn waiting_request_survives_cancellation_of_the_first_dialer() {
    cancel_dial_at_cap_one(true).await;
}
