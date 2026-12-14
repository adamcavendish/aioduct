use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use futures_channel::oneshot;

// A normal HTTP/2 server automatically acknowledges PINGs without exposing
// them to the handler. Observe the frames on one connection instead.
fn peer(listener: TcpListener, ping: oneshot::Sender<()>) {
    let (mut socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut preface = [0; 24];
    socket.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    socket.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap(); // SETTINGS
    let mut ping = Some(ping);
    let mut requests = 0;
    let mut pings = 0;
    while requests < 2 {
        let mut header = [0; 9];
        socket.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        let mut payload = vec![0; len as usize];
        socket.read_exact(&mut payload).unwrap();
        match header[3] {
            0x04 if header[4] & 1 == 0 => {
                socket.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap();
            }
            0x01 => {
                // HEADERS with indexed :status 200, then DATA with END_STREAM.
                let stream = &header[5..9];
                let mut response = vec![0, 0, 1, 1, 4];
                response.extend_from_slice(stream);
                response.push(0x88);
                response.extend_from_slice(&[0, 0, 13, 0, 1]);
                response.extend_from_slice(stream);
                response.extend_from_slice(b"hello aioduct");
                socket.write_all(&response).unwrap();
                requests += 1;
            }
            0x06 => {
                // RFC 9113 §6.7 requires the ACK to echo all eight bytes.
                assert_eq!(len, 8);
                assert_eq!(&header[5..], &[0; 4]);
                assert_eq!(header[4] & 1, 0);
                header[4] = 1;
                socket.write_all(&header).unwrap();
                socket.write_all(&payload).unwrap();
                // A second PING also proves that the first ACK rearmed
                // the timer before the next request.
                if requests == 1 {
                    pings += 1;
                    if pings == 2 {
                        ping.take().unwrap().send(()).unwrap();
                    }
                }
            }
            _ => {}
        }
    }
}

fn spawn_keep_alive_peer() -> (String, oneshot::Receiver<()>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let (ping, ack) = oneshot::channel();
    let server = std::thread::spawn(move || peer(listener, ping));
    (url, ack, server)
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_idle_reuse_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use super::super::super::{Duration, RuntimeCompletion, spawn_keep_alive_peer};

                #[test]
                fn idle_ping_allows_reuse() {
                    let (url, ack, server) = spawn_keep_alive_peer();
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder()
                            .http2_keep_alive_interval(Duration::from_millis(50))
                            .http2_keep_alive_while_idle(true)
                            .http2_keep_alive_timeout(Duration::from_secs(1))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let get = async || {
                            let response = client
                                .get(&url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.status(), 200);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        };
                        get().await;
                        assert_eq!(client.pool_stats().in_flight_requests, 0);
                        ack.await.expect("peer did not acknowledge an idle PING");
                        get().await;
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    server.join().unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_idle_reuse_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_idle_reuse_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use super::super::super::{Duration, RuntimeCompletion, spawn_keep_alive_peer};

            #[test]
            fn idle_ping_allows_reuse() {
                let (url, ack, server) = spawn_keep_alive_peer();
                aioduct::runtime::CompioRuntime::block_on(async {
                    let client = aioduct::CompioClient::builder()
                        .http2_keep_alive_interval(Duration::from_millis(50))
                        .http2_keep_alive_while_idle(true)
                        .http2_keep_alive_timeout(Duration::from_secs(1))
                        .timeout(Duration::from_secs(2))
                        .build_local()
                        .unwrap();
                    let get = async || {
                        let response = client
                            .get_local(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), 200);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    };
                    get().await;
                    assert_eq!(client.pool_stats().in_flight_requests, 0);
                    ack.await.expect("peer did not acknowledge an idle PING");
                    get().await;
                    assert_eq!(client.pool_stats().checkout_hits, 1);
                })
                .unwrap();
                server.join().unwrap();
            }
        }
    }
}
