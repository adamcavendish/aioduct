use super::*;
use crate::body::{BoxBodySend, RequestBody};
use crate::h3_transport::{Endpoints, connect_h3, send_on_h3};
use crate::pool::{HttpConnection, PooledConnection, ProtocolHint};
use crate::quic::{H3UdpSocket, QuicEndpoint, QuicRuntime, RuntimePollQuic};
use crate::runtime::test_runtime::DevPollRuntime;
use bytes::Bytes;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::UdpSocket;

// Keep QUIC's actual disposal ordering with a loopback RTT for the
// abandoned candidate, whether it shares a socket or owns one.
const INITIAL_RTT: Duration = Duration::from_millis(10);

fn build_quic_endpoint(tls: Arc<rustls::ClientConfig>, local: IpAddr) -> QuicEndpoint {
    let config = crate::Http3Config::new().initial_rtt(INITIAL_RTT);
    let Endpoints::Shared(endpoints) = Endpoints::new_with::<DevPollRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<DevPollRuntime>(),
        tls,
        crate::h3_transport::UdpBindOptions::from_local(Some(local)),
        false,
        Some(&config),
        None,
        false,
    )
    .unwrap() else {
        unreachable!()
    };
    endpoints.for_addr((local, 0).into()).unwrap()
}

// Each ingress has one client and forwards a single QUIC connection.
async fn forward(ingress: UdpSocket, server: SocketAddr) {
    let mut buf = vec![0; 65536];
    let (len, client) = ingress.recv_from(&mut buf).await.unwrap();
    ingress.send_to(&buf[..len], server).await.unwrap();
    loop {
        let (len, from) = ingress.recv_from(&mut buf).await.unwrap();
        let dest = if from == server { client } else { server };
        ingress.send_to(&buf[..len], dest).await.unwrap();
    }
}

async fn get(pooled: &mut PooledConnection<BoxBodySend>, path: &str) -> crate::Response {
    let uri: http::Uri = format!("https://localhost/{path}").parse().unwrap();
    let request = http::Request::get(&uri)
        .body(RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new()).into_box_body())
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        panic!("expected HTTP/3");
    };
    send_on_h3::<DevPollRuntime>(sender, request, uri, None, None)
        .await
        .unwrap()
}

#[derive(Default)]
struct DialWake(AtomicBool);

impl Wake for DialWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn fresh_h3_dial_waits_for_loser_disposal_while_winner_streams() {
    tokio::time::timeout(Duration::from_secs(15), exercise_two_slots(false))
        .await
        .expect("two-slot H3 experiment timed out");
}

#[tokio::test]
async fn exclusive_h3_endpoint_releases_loser_slot_while_winner_streams() {
    tokio::time::timeout(Duration::from_secs(15), exercise_two_slots(true))
        .await
        .expect("exclusive endpoint did not release its candidate");
}

// The creator retains one reference to the actual runtime socket. After all
// managed handles and driver futures are gone it can prove exclusive ownership.
fn exclusive_endpoint(
    ip: IpAddr,
    tls: &Arc<rustls::ClientConfig>,
) -> (QuicEndpoint, Arc<dyn H3UdpSocket>) {
    let runtime: Arc<dyn QuicRuntime> = Arc::new(RuntimePollQuic::<DevPollRuntime>::new());
    let socket: Arc<dyn H3UdpSocket> = Arc::from(
        runtime
            .wrap_udp_socket(std::net::UdpSocket::bind((ip, 0)).unwrap())
            .unwrap(),
    );
    let mut tls = (**tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = QuicEndpoint::new(
        quinn_proto::EndpointConfig::default(),
        socket.clone(),
        runtime,
    );
    let mut transport = quinn_proto::TransportConfig::default();
    transport.initial_rtt(INITIAL_RTT);
    let mut config = quinn_proto::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    ep.set_default_client_config(config);
    (ep, socket)
}

async fn exercise_two_slots(exclusive: bool) {
    let next_chunk = Arc::new(tokio::sync::Notify::new());
    let signal = next_chunk.clone();
    let (server, cert, counter) =
        aioduct_test_server::h3::h3_server_streaming(move |request, mut stream| {
            let next_chunk = signal.clone();
            async move {
                stream.send_response(http::Response::new(())).await.unwrap();
                if request.uri().path() == "/winner" {
                    for chunk in [b"held".as_slice(), b"released"] {
                        next_chunk.notified().await;
                        stream.send_data(Bytes::from_static(chunk)).await.unwrap();
                    }
                }
                stream.finish().await.unwrap();
            }
        })
        .await;
    let tls = aioduct_test_server::tls::make_client_config(&cert);
    let pool = pool(2, 0, 1);
    let key = PoolKey::with_hint(
        http::uri::Scheme::HTTPS,
        "localhost".parse().unwrap(),
        ProtocolHint::Http3,
    );
    let a_ingress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c_ingress = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    c_ingress.set_nonblocking(true).unwrap();
    let c_addr = c_ingress.local_addr().unwrap();

    let a = dial(&pool, &key);
    let endpoint = build_quic_endpoint(tls.clone(), server.ip());
    let a_connect = endpoint
        .connect(a_ingress.local_addr().unwrap(), "localhost")
        .unwrap();
    let b = dial(&pool, &key);
    let b_done = b.completion();
    let b_task = b_done.group.track(pending()).unwrap();
    let (b_endpoint, b_socket) = if exclusive {
        let (ep, socket) = exclusive_endpoint(server.ip(), &tls);
        assert_ne!(ep.local_addr().unwrap(), endpoint.local_addr().unwrap());
        (ep, Some(socket))
    } else {
        (endpoint.clone(), None)
    };
    let b_addr = b_endpoint.local_addr().unwrap();
    let b_connect = b_endpoint
        .connect(sink.local_addr().unwrap(), "localhost")
        .unwrap();
    let b_driver = b_connect.driver().clone();
    let b_endpoint_driver = b_endpoint.driver().clone();
    let held_endpoint = exclusive.then(|| b_endpoint.clone());
    assert!(sink.recv(&mut [0; 2048]).await.unwrap() >= 1200);
    // Only now can A's first datagram reach the H3 server.
    let a_relay = tokio::spawn(forward(a_ingress, server));
    let mut winner = a
        .establish(
            connect_h3::<DevPollRuntime>(a_connect.await.unwrap(), None)
                .await
                .unwrap(),
        )
        .unwrap();
    let mut body = get(winner.value_mut(), "winner").await.into_bytes_stream();
    pool.retire(b_done.id);
    if exclusive {
        b_endpoint.close(0u32.into(), b"lost race");
    }
    drop(b_connect);
    drop(b_endpoint);
    let retire = b_socket.map(|mut socket| {
        let done = b_done.clone();
        let connection = b_driver.clone();
        let endpoint = b_endpoint_driver.clone();
        tokio::spawn(async move {
            tokio::join!(connection.disposed(), endpoint.disposed());
            // A failed uniqueness check cannot publish a successful receipt.
            assert!(Arc::get_mut(&mut socket).is_some());
            drop(socket);
            done.io_disposed();
        })
    });

    let wake = Arc::new(DialWake::default());
    let waker = Waker::from(wake.clone());
    let mut c_dial = Box::pin(async {
        let Acquired::Dial(slot) = pool.acquire_tcp(key, false, None, true).await.unwrap() else {
            panic!("C requires a fresh transport");
        };
        let candidate = slot.start().unwrap();
        let ep = if exclusive {
            build_quic_endpoint(tls.clone(), server.ip())
        } else {
            endpoint.clone()
        };
        let connecting = ep.connect(c_addr, "localhost").unwrap();
        (candidate, connecting, ep)
    });
    let mut assert_blocked = || {
        assert!(
            c_dial
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(charged(&pool), 2);
        assert_eq!(
            endpoint.stats().outgoing_handshakes,
            if exclusive { 1 } else { 2 }
        );
        assert_eq!(
            c_ingress.recv_from(&mut [0; 2048]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
        );
    };
    assert_blocked();
    next_chunk.notify_one();
    assert_eq!(body.next().await.unwrap().unwrap().as_ref(), b"held");
    drop(b); // B's setup owner is gone.
    assert_blocked();
    let mut tasks = Box::pin(b_done.tasks_disposed());
    assert!(poll(&mut tasks).is_pending());
    drop(b_task);
    tasks.await;
    b_driver.disposed().await;
    assert_blocked();
    wake.0.store(false, Ordering::SeqCst);
    if exclusive {
        let held = held_endpoint.expect("exclusive case must keep B's endpoint alive");
        let retire = retire.expect("exclusive case requires the real disposal observer");
        held.wait_idle().await;
        assert_eq!(held.open_connections(), 0);
        assert!(poll(&mut Box::pin(b_endpoint_driver.disposed())).is_pending());
        assert_eq!(
            std::net::UdpSocket::bind(b_addr).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        assert_blocked();
        drop(held);
        retire.await.unwrap();
    } else {
        // Shared-endpoint control with a deliberately injected I/O receipt.
        b_done.io_disposed();
    }
    assert!(
        wake.0.load(Ordering::SeqCst),
        "B's final receipt must wake C"
    );
    let (candidate, connecting, c_endpoint) = c_dial.await;
    assert_ne!(candidate.completion().id, b_done.id);
    let c_relay = tokio::spawn(forward(UdpSocket::from_std(c_ingress).unwrap(), server));
    let mut fresh = candidate
        .establish(
            connect_h3::<DevPollRuntime>(connecting.await.unwrap(), None)
                .await
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        get(fresh.value_mut(), "fresh").await.status(),
        http::StatusCode::OK
    );
    assert_eq!(charged(&pool), 2);
    assert_eq!(
        c_endpoint.stats().outgoing_handshakes,
        if exclusive { 1 } else { 3 }
    );
    next_chunk.notify_one();
    assert_eq!(body.next().await.unwrap().unwrap().as_ref(), b"released");
    assert!(body.next().await.is_none());
    assert_eq!(counter.requests(), 2);
    assert_eq!(counter.connections(), 2);
    drop((fresh, winner, body));
    endpoint.close(0u32.into(), b"test complete");
    c_endpoint.close(0u32.into(), b"test complete");
    tokio::join!(endpoint.wait_idle(), c_endpoint.wait_idle());
    a_relay.abort();
    c_relay.abort();
}
