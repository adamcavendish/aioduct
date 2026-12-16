use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(feature = "rustls")]
use std::time::Duration;

use aioduct_test_server::h1::hello;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::proxy::multi_runtime::LoopbackThread;

const EXPECTED_PROXY_AUTH: &str = "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProxyDetail {
    Tcp,
    Tls,
}

#[derive(Clone, Default)]
struct ProxyDetailObserver(Arc<Mutex<Vec<ProxyDetail>>>);

aioduct_test_support::impl_connection_observer!(ProxyDetailObserver);
impl aioduct::ConnectionObservation for ProxyDetailObserver {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        let detail = match event {
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TcpConnect,
                ..
            } => Some(ProxyDetail::Tcp),
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TlsHandshake,
                ..
            } => Some(ProxyDetail::Tls),
            _ => None,
        };
        if let Some(detail) = detail {
            self.0.lock().unwrap().push(detail);
        }
    }
}

impl ProxyDetailObserver {
    fn details(&self) -> Vec<ProxyDetail> {
        self.0.lock().unwrap().clone()
    }
}

#[cfg(feature = "rustls")]
#[derive(Clone)]
struct LiveProxyPhaseObserver(futures_channel::mpsc::UnboundedSender<ProxyDetail>);

#[cfg(feature = "rustls")]
aioduct_test_support::impl_connection_observer!(LiveProxyPhaseObserver);
#[cfg(feature = "rustls")]
impl aioduct::ConnectionObservation for LiveProxyPhaseObserver {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        let phase = match event {
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TcpConnect,
                ..
            } => Some(ProxyDetail::Tcp),
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TlsHandshake,
                ..
            } => Some(ProxyDetail::Tls),
            _ => None,
        };
        if let Some(phase) = phase {
            let _ = self.0.unbounded_send(phase);
        }
    }
}

fn spawn_counting_h2_server() -> (
    LoopbackThread,
    SocketAddr,
    aioduct_test_server::ConnectionCounter,
) {
    let (thread, (addr, counter)) = LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
    (thread, addr, counter)
}

fn spawn_silent_h2c_then_h1_origin() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let connection = accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if connection == 0 {
                        let mut preface = [0_u8; 24];
                        if stream.read_exact(&mut preface).await.is_ok() {
                            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                            std::future::pending::<()>().await;
                        }
                        return;
                    }

                    let io = aioduct_test_server::TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, hyper::service::service_fn(hello))
                        .await;
                });
            }
        });
        addr
    })
}

fn spawn_closing_proxy_endpoint() -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = Arc::clone(&connections);
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut byte = [0_u8; 1];
                    let _ = stream.read(&mut byte).await;
                });
            }
        });
        addr
    });
    (thread, addr, connections)
}

fn spawn_rejecting_connect_proxy() -> (
    LoopbackThread,
    SocketAddr,
    Arc<Mutex<Vec<http::request::Parts>>>,
) {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let server_recorded = Arc::clone(&recorded);
    let (thread, addr) = LoopbackThread::spawn(async move {
        let (addr, _) = aioduct_test_server::h1::h1_server_with(move |req| {
            server_recorded.lock().unwrap().push(req.into_parts().0);
            async {
                Ok(hyper::Response::builder()
                    .status(http::StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                    .unwrap())
            }
        })
        .await;
        addr
    });
    (thread, addr, recorded)
}

fn spawn_socks5_ip_literal_proxy(
    target: SocketAddr,
) -> (LoopbackThread, SocketAddr, std::sync::mpsc::Receiver<u8>) {
    let (atyp_tx, atyp_rx) = std::sync::mpsc::channel();
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let mut greeting = [0_u8; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut request = [0_u8; 10];
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&request[4..8], &[127, 0, 0, 1]);
            assert_eq!(u16::from_be_bytes([request[8], request[9]]), target.port());
            let _ = atyp_tx.send(request[3]);

            let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        addr
    });
    (thread, addr, atyp_rx)
}

fn spawn_socks5_fallback_proxy() -> (LoopbackThread, SocketAddr, Arc<Mutex<Vec<SocketAddr>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_server = Arc::clone(&captured);
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for attempt in 0..2 {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                let mut greeting = [0_u8; 3];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                client.write_all(&[0x05, 0x00]).await.unwrap();

                let mut request = [0_u8; 10];
                client.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[0x05, 0x01, 0x00, 0x01]);
                let requested = SocketAddr::from((
                    [request[4], request[5], request[6], request[7]],
                    u16::from_be_bytes([request[8], request[9]]),
                ));
                captured_server.lock().unwrap().push(requested);

                if attempt == 0 {
                    client
                        .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    continue;
                }

                let mut upstream = tokio::net::TcpStream::connect(requested).await.unwrap();
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
        addr
    });
    (thread, addr, captured)
}

fn spawn_socks5_auth_proxy() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 256];
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n < 3 || buf[0] != 0x05 {
                        return;
                    }

                    client.write_all(&[0x05, 0x02]).await.unwrap();

                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n < 3 || buf[0] != 0x01 {
                        return;
                    }
                    let ulen = buf[1] as usize;
                    let username = String::from_utf8_lossy(&buf[2..2 + ulen]).to_string();
                    let plen = buf[2 + ulen] as usize;
                    let password =
                        String::from_utf8_lossy(&buf[3 + ulen..3 + ulen + plen]).to_string();

                    if username == "proxyuser" && password == "proxypass" {
                        client.write_all(&[0x01, 0x00]).await.unwrap();
                    } else {
                        client.write_all(&[0x01, 0x01]).await.unwrap();
                        return;
                    }

                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n < 7 {
                        return;
                    }

                    let port = match buf[3] {
                        0x01 => u16::from_be_bytes([buf[8], buf[9]]),
                        0x03 => {
                            let domain_len = buf[4] as usize;
                            let port_offset = 5 + domain_len;
                            u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]])
                        }
                        0x04 => u16::from_be_bytes([buf[20], buf[21]]),
                        _ => return,
                    };

                    let target = format!("127.0.0.1:{port}");
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };

                    client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();

                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        addr
    })
}

fn spawn_rejecting_socks5_proxy() -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = Arc::clone(&connections);
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut greeting = [0_u8; 2];
                    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0_u8; greeting[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0xff]).await;
                });
            }
        });
        addr
    });
    (thread, addr, connections)
}

fn spawn_socks4_proxy() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 512];
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n < 9 || buf[0] != 0x04 || buf[1] != 0x01 {
                        return;
                    }
                    let port = u16::from_be_bytes([buf[2], buf[3]]);
                    let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await
                    else {
                        let _ = client.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]).await;
                        return;
                    };
                    client
                        .write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        addr
    })
}

fn spawn_forced_socks4_proxy() -> (
    LoopbackThread,
    SocketAddr,
    std::sync::mpsc::Receiver<SocketAddr>,
) {
    let (target_tx, target_rx) = std::sync::mpsc::channel();
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut downstream, _)) = listener.accept().await else {
                return;
            };
            let mut request = [0_u8; 8];
            downstream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..2], &[0x04, 0x01]);
            let requested = SocketAddr::from((
                [request[4], request[5], request[6], request[7]],
                u16::from_be_bytes([request[2], request[3]]),
            ));
            loop {
                if downstream.read_u8().await.unwrap() == 0 {
                    break;
                }
            }
            let _ = target_tx.send(requested);

            let mut upstream = tokio::net::TcpStream::connect(requested).await.unwrap();
            downstream
                .write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
        });
        addr
    });
    (thread, addr, target_rx)
}

#[cfg(feature = "rustls")]
fn spawn_stalled_https_proxy() -> (LoopbackThread, SocketAddr, Arc<tokio::sync::Notify>) {
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = Arc::clone(&release);
    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            server_release.notified().await;
            drop(stream);
        });
        addr
    });
    (thread, addr, release)
}

#[cfg(feature = "rustls")]
fn spawn_closing_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(stream);
        });
        addr
    })
}

#[cfg(feature = "rustls")]
fn spawn_tls_h1_origin(
    alpn_protocols: Vec<Vec<u8>>,
) -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
) {
    let (thread, (addr, cert)) = LoopbackThread::spawn(async move {
        let alpn = alpn_protocols.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let (addr, cert, _) = aioduct_test_server::tls::tls_h1_server(&alpn).await;
        (addr, cert)
    });
    (thread, addr, cert)
}

#[cfg(feature = "rustls")]
fn spawn_tls_h2_origin() -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
) {
    let (thread, (addr, cert)) = LoopbackThread::spawn(async move {
        let (addr, cert, _) = aioduct_test_server::tls::tls_h2_server().await;
        (addr, cert)
    });
    (thread, addr, cert)
}

#[cfg(feature = "rustls")]
fn spawn_unknown_alpn_origin_probe() -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    std::sync::mpsc::Receiver<usize>,
) {
    let (read_tx, read_rx) = std::sync::mpsc::channel();
    let (thread, (addr, cert)) = LoopbackThread::spawn(async move {
        aioduct_test_server::tls::install_crypto_provider();
        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let cert_der = cert.cert_der.clone();
        let mut config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
        config.alpn_protocols = vec![b"custom-proto".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return;
            };
            let mut byte = [0_u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
            let _ = read_tx.send(read);
        });
        (addr, cert_der)
    });
    (thread, addr, cert, read_rx)
}

#[cfg(feature = "rustls")]
fn spawn_tls_origin_aborting_before_http() -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
) {
    let (thread, (addr, cert)) = LoopbackThread::spawn(async move {
        aioduct_test_server::tls::install_crypto_provider();
        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let cert_der = cert.cert_der.clone();
        let mut config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            if let Ok(tls) = acceptor.accept(stream).await {
                drop(tls);
            }
        });
        (addr, cert_der)
    });
    (thread, addr, cert)
}

#[cfg(feature = "rustls")]
struct HttpsProxyFixture {
    _thread: LoopbackThread,
    addr: SocketAddr,
    cert: rustls::pki_types::CertificateDer<'static>,
    connections: Arc<AtomicUsize>,
    connect_targets: Arc<Mutex<Vec<String>>>,
    client_certificate_seen: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "rustls")]
impl HttpsProxyFixture {
    fn spawn() -> Self {
        Self::spawn_with_options(true, None)
    }

    fn spawn_without_alpn() -> Self {
        Self::spawn_with_options(false, None)
    }

    fn spawn_observing_client_certificate(
        client_certificate: rustls::pki_types::CertificateDer<'static>,
    ) -> Self {
        Self::spawn_with_options(true, Some(client_certificate))
    }

    fn spawn_with_options(
        advertise_http1_alpn: bool,
        client_certificate: Option<rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        aioduct_test_server::tls::install_crypto_provider();
        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let cert_der = cert.cert_der.clone();
        let builder = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions");
        let builder = match client_certificate {
            Some(client_certificate) => {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(client_certificate).unwrap();
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    aioduct_test_server::tls::crypto_provider(),
                )
                .allow_unauthenticated()
                .build()
                .unwrap();
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let mut server_config = builder
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
        if advertise_http1_alpn {
            server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let connections = Arc::new(AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let connect_targets = Arc::new(Mutex::new(Vec::new()));
        let server_targets = Arc::clone(&connect_targets);
        let client_certificate_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_cert_seen = Arc::clone(&client_certificate_seen);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("localhost:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    server_connections.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let server_cert_seen = Arc::clone(&server_cert_seen);
                    let server_targets = Arc::clone(&server_targets);
                    tokio::spawn(async move {
                        let Ok(mut client) = acceptor.accept(tcp).await else {
                            return;
                        };
                        if client
                            .get_ref()
                            .1
                            .peer_certificates()
                            .is_some_and(|certificates| !certificates.is_empty())
                        {
                            server_cert_seen.store(true, Ordering::SeqCst);
                        }
                        if advertise_http1_alpn
                            && client.get_ref().1.alpn_protocol() != Some(b"http/1.1")
                        {
                            return;
                        }

                        let mut request = Vec::new();
                        let mut chunk = [0_u8; 512];
                        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                            let Ok(n) = client.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 || request.len() + n > 8192 {
                                return;
                            }
                            request.extend_from_slice(&chunk[..n]);
                        }
                        let head = String::from_utf8_lossy(&request);
                        if !head.starts_with("CONNECT ") {
                            return;
                        }
                        let Some(target) = head.split_whitespace().nth(1) else {
                            return;
                        };
                        server_targets.lock().unwrap().push(target.to_owned());
                        let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                            return;
                        };
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            });
            addr
        });

        Self {
            _thread: thread,
            addr,
            cert: cert_der,
            connections,
            connect_targets,
            client_certificate_seen,
        }
    }
}

macro_rules! proxy_extended_contract {
    ($name:ident, $runtime:ty, $client:ident) => {
        pub mod $name {
            pub mod core {
                use std::net::SocketAddr;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{ProxyChain, ProxyConfig, ProxySettings, RetryConfig};
                use aioduct_test_server::h1::{H1Server, hello};
                use bytes::Bytes;
                use http::{Method, Request, StatusCode, Uri, Version};
                use http_body_util::Full;

                use super::super::super::{
                    EXPECTED_PROXY_AUTH, ProxyDetail, ProxyDetailObserver,
                    spawn_closing_proxy_endpoint, spawn_counting_h2_server,
                    spawn_forced_socks4_proxy, spawn_rejecting_connect_proxy,
                    spawn_rejecting_socks5_proxy, spawn_silent_h2c_then_h1_origin,
                    spawn_socks4_proxy, spawn_socks5_auth_proxy, spawn_socks5_fallback_proxy,
                    spawn_socks5_ip_literal_proxy,
                };
                use crate::proxy::multi_runtime::{ConnectProxyFixture, Socks5ProxyFixture};

                #[test]
                fn connect_tunnel_detects_407_and_sends_proxy_auth_http() {
                    let (_thread, proxy_addr, recorded) = spawn_rejecting_connect_proxy();
                    let targets = [
                        ("http://origin.test/path", "origin.test:80"),
                        ("http://origin.test:8080/path", "origin.test:8080"),
                    ];

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let unauthed = Client::builder()
                            .proxy(ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        for &(url, target) in &targets {
                            let err = unauthed.get(url).unwrap().send().await.unwrap_err();
                            assert!(err.to_string().contains("407"), "{err:?}");
                            let parts = recorded.lock().unwrap().pop().unwrap();
                            assert_eq!(parts.method, Method::CONNECT);
                            assert_eq!(parts.uri, target);
                        }

                        let authed = Client::builder()
                            .proxy(
                                ProxyConfig::http(&format!("http://{proxy_addr}"))
                                    .unwrap()
                                    .basic_auth("Aladdin", "open sesame"),
                            )
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        for &(url, target) in &targets {
                            let _ = authed.get(url).unwrap().send().await.unwrap_err();
                            let parts = recorded.lock().unwrap().pop().unwrap();
                            assert_eq!(parts.method, Method::CONNECT);
                            assert_eq!(parts.uri, target);
                            assert_eq!(
                                parts.headers[http::header::PROXY_AUTHORIZATION],
                                EXPECTED_PROXY_AUTH
                            );
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn overlong_socks5h_targets_fail_before_one_or_two_hop_proxy_io() {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    listener.set_nonblocking(true).unwrap();
                    let first_addr = listener.local_addr().unwrap();
                    let long_host = format!("{}.test", "a".repeat(256));

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let one_hop = Client::builder()
                            .proxy(ProxyConfig::socks5h(&format!("socks5h://{first_addr}")).unwrap())
                            .build()
                            .unwrap();
                        let error = one_hop
                            .get(&format!("http://{long_host}/one-hop"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(error.to_string().contains("255 bytes"), "{error}");

                        let two_hop = Client::builder()
                            .proxy_chain(ProxyChain::new(vec![
                                ProxyConfig::socks5h(&format!("socks5h://{first_addr}")).unwrap(),
                                ProxyConfig::http(&format!("http://{long_host}:8080")).unwrap(),
                            ]))
                            .build()
                            .unwrap();
                        let error = two_hop
                            .get("http://origin.test/two-hop")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(error.to_string().contains("255 bytes"), "{error}");
                    })
                    .unwrap();

                    assert!(
                        matches!(
                            listener.accept(),
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                        ),
                        "unencodable SOCKS5h target reached the first proxy"
                    );
                }

                #[test]
                fn socks5h_ip_literal_uses_ip_address_type() {
                    let target = H1Server::spawn(hello);
                    let (_proxy_thread, socks5_addr, atyp_rx) =
                        spawn_socks5_ip_literal_proxy(target.addr);

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(
                                ProxyConfig::socks5h(&format!("socks5h://{socks5_addr}")).unwrap(),
                            )
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://127.0.0.1:{}/", target.addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(
                        atyp_rx
                            .recv_timeout(Duration::from_secs(2))
                            .expect("SOCKS5 CONNECT address type"),
                        0x01
                    );
                }

                #[test]
                fn socks5_target_address_fallback() {
                    let target = H1Server::spawn(hello);
                    let request_port = if target.addr.port() == u16::MAX {
                        u16::MAX - 1
                    } else {
                        target.addr.port() + 1
                    };
                    let unavailable = SocketAddr::from(([127, 0, 0, 2], 9));
                    let (_proxy_thread, socks5_addr, captured) = spawn_socks5_fallback_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5(&format!("socks5://{socks5_addr}")).unwrap())
                            .resolve_to_addrs("socks-target.test", &[unavailable, target.addr])
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://socks-target.test:{request_port}/fallback"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(
                            captured.lock().unwrap().as_slice(),
                            &[unavailable, target.addr]
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn socks5_proxy_endpoint_falls_back_after_negotiation_transport_failure() {
                    let target = H1Server::spawn(hello);
                    let (_closing_thread, closing_addr, closing_connections) =
                        spawn_closing_proxy_endpoint();
                    let proxy = Socks5ProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5("socks5://proxy.test:1080").unwrap())
                            .resolve_to_addrs("proxy.test", &[closing_addr, proxy.addr])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/post-tcp-socks-fallback", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(closing_connections.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn proxy_tcp_observer_fires_before_socks_auth_failure() {
                    let (_proxy_thread, socks5_addr) = spawn_socks5_auth_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .proxy(
                                ProxyConfig::socks5(&format!("socks5://{socks5_addr}"))
                                    .unwrap()
                                    .basic_auth("proxyuser", "wrong"),
                            )
                            .observer(observer.clone())
                            .build()
                            .unwrap();

                        let err = client
                            .forward(
                                Request::builder()
                                    .uri("/auth-failure")
                                    .header(http::header::HOST, "downstream.test")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                            .upstream("http://127.0.0.1:80".parse::<Uri>().unwrap())
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap_err();

                        assert!(
                            err.to_string().contains("authentication failed"),
                            "expected SOCKS5 authentication failure, got: {err}"
                        );
                        assert_eq!(
                            observer.details(),
                            [ProxyDetail::Tcp],
                            "SOCKS TCP observation should precede auth failure and report only the completed transport phase"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn socks5_auth_negotiation_failure_survives_configured_retry() {
                    let (_proxy_thread, socks5_addr, proxy_connections) =
                        spawn_rejecting_socks5_proxy();
                    let first = SocketAddr::from(([127, 0, 0, 2], 8080));
                    let second = SocketAddr::from(([127, 0, 0, 1], 8080));

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5(&format!("socks5://{socks5_addr}")).unwrap())
                            .resolve_to_addrs("auth-target.test", &[first, second])
                            .observer(observer.clone())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(10))
                                    .max_backoff(Duration::from_millis(10)),
                            )
                            .build()
                            .unwrap();

                        let error = client
                            .forward(
                                Request::builder()
                                    .uri("/auth-failure")
                                    .header(http::header::HOST, "downstream.test")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                            .upstream("http://auth-target.test:8080".parse::<Uri>().unwrap())
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap_err();

                        assert!(
                            error.to_string().contains("no acceptable authentication"),
                            "unexpected error: {error}"
                        );
                        assert_eq!(
                            observer.details(),
                            [ProxyDetail::Tcp],
                            "a completed proxy TCP connection must be observed before SOCKS negotiation fails"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        proxy_connections.load(Ordering::SeqCst),
                        1,
                        "fatal SOCKS authentication failures must bypass configured retry and target fallback"
                    );
                }

                #[test]
                fn proxy_selector_is_snapshotted_once_per_dispatch() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();
                    let selector_calls = Arc::new(AtomicUsize::new(0));
                    let selector_calls2 = Arc::clone(&selector_calls);
                    let config = ProxyConfig::http(&proxy.url()).unwrap();
                    let settings = ProxySettings::default().custom(move |_uri| {
                        selector_calls2.fetch_add(1, Ordering::SeqCst);
                        Some(config.clone())
                    });

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy_settings(settings)
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/snapshot", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(selector_calls.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn socks5_proxy_with_auth() {
                    let target = H1Server::spawn(hello);
                    let (_proxy_thread, socks5_addr) = spawn_socks5_auth_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(
                                ProxyConfig::socks5(&format!("socks5://{socks5_addr}"))
                                    .unwrap()
                                    .basic_auth("proxyuser", "proxypass"),
                            )
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://127.0.0.1:{}/", target.addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn socks4_proxy_forwards_plain_http() {
                    let target = H1Server::spawn(hello);
                    let (_proxy_thread, socks4_addr) = spawn_socks4_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks4(&format!("socks4://{socks4_addr}")).unwrap())
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://127.0.0.1:{}/", target.addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn ipv4_force_addr_is_the_effective_socks4_destination_for_an_ipv6_origin() {
                    let target = H1Server::spawn(hello);

                    for scheme in ["socks4", "socks4a"] {
                        let (_proxy_thread, proxy_addr, captured_target) =
                            spawn_forced_socks4_proxy();
                        <$runtime as RuntimeCompletion>::block_on(async {
                            let client = Client::builder()
                                .proxy(
                                    ProxyConfig::socks4(&format!("{scheme}://{proxy_addr}"))
                                        .unwrap(),
                                )
                                .timeout(Duration::from_secs(2))
                                .build()
                                .unwrap();
                            let logical_url = "http://[2001:db8::1]:8080/forced";

                            let no_override =
                                client.get(logical_url).unwrap().send().await.unwrap_err();
                            assert!(no_override.to_string().contains("IPv6"), "{no_override}");

                            let ipv6_override = client
                                .get(logical_url)
                                .unwrap()
                                .force_addr("[::1]:8080".parse().unwrap())
                                .send()
                                .await
                                .unwrap_err();
                            assert!(
                                ipv6_override.to_string().contains("force_addr"),
                                "{ipv6_override}"
                            );

                            let response = client
                                .get(logical_url)
                                .unwrap()
                                .force_addr(target.addr)
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        })
                        .unwrap();

                        assert_eq!(
                            captured_target
                                .recv_timeout(Duration::from_secs(1))
                                .unwrap(),
                            target.addr
                        );
                    }
                }

                #[test]
                fn h2_origin_reports_http1_proxy_tcp_protocol() {
                    let (_h2_thread, target_addr, _) = spawn_counting_h2_server();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .observer(observer.clone())
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{target_addr}/h2-through-proxy"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.version(), Version::HTTP_2);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(observer.details(), [ProxyDetail::Tcp]);
                    })
                    .unwrap();
                }

                #[test]
                fn adaptive_h2c_probes_h2_through_proxy_and_caches_route() {
                    let (_h2_thread, target_addr, _) = spawn_counting_h2_server();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();
                        let upstream: Uri = format!("http://{target_addr}").parse().unwrap();

                        for path in ["/first", "/cached"] {
                            let request = Request::builder()
                                .uri(path)
                                .header(http::header::HOST, "downstream.test")
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            let response = client
                                .forward(request)
                                .upstream(upstream.clone())
                                .adaptive_h2c()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        proxy.connection_count(),
                        1,
                        "the cached H2 tunnel should be reused"
                    );
                }

                #[test]
                fn adaptive_h2c_reconnects_same_proxy_route_for_h1_fallback() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .pool_max_connections_per_key(1)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();
                        let upstream: Uri = format!("http://{}", target.addr).parse().unwrap();

                        for path in ["/fallback", "/cached"] {
                            let request = Request::builder()
                                .uri(path)
                                .header(http::header::HOST, "downstream.test")
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            let response = client
                                .forward(request)
                                .upstream(upstream.clone())
                                .adaptive_h2c()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        proxy.connection_count(),
                        2,
                        "one H2 probe tunnel and one cached H1 fallback tunnel are expected"
                    );
                }

                #[test]
                fn adaptive_h2c_times_out_silent_settings_through_proxy() {
                    let (_origin_thread, target_addr) = spawn_silent_h2c_then_h1_origin();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();
                        let request = Request::builder()
                            .uri("/silent-settings")
                            .header(http::header::HOST, "downstream.test")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let send = std::pin::pin!(
                            client
                                .forward(request)
                                .upstream(format!("http://{target_addr}"))
                                .adaptive_h2c()
                                .send()
                        );
                        let timeout = std::pin::pin!(<$runtime as RuntimeCompletion>::sleep(
                            Duration::from_secs(2)
                        ));
                        let response = match futures_util::future::select(send, timeout).await {
                            futures_util::future::Either::Left((result, _)) => result.unwrap(),
                            futures_util::future::Either::Right(_) => {
                                panic!("silent HTTP/2 SETTINGS probe did not fall back")
                            }
                        };
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(
                        proxy.connection_count(),
                        2,
                        "the timed-out H2 probe must reconnect through the same proxy for H1"
                    );
                }

                #[test]
                fn adaptive_h2c_cache_distinguishes_locally_resolved_socks5_targets() {
                    let h1_target = H1Server::spawn(hello);
                    let (_h2_thread, h2_addr, h2_counter) = spawn_counting_h2_server();
                    let socks = Socks5ProxyFixture::spawn();
                    let resolution_count = Arc::new(AtomicUsize::new(0));
                    let resolver_count = Arc::clone(&resolution_count);
                    let h1_addr = h1_target.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5(&format!("socks5://{}", socks.addr)).unwrap())
                            .resolver(move |request: aioduct::ResolveRequest| {
                                assert_eq!(request.host, "adaptive-socks-target.test");
                                let addr = match resolver_count.fetch_add(1, Ordering::SeqCst) {
                                    0 => h1_addr,
                                    _ => h2_addr,
                                };
                                async move { Ok(vec![addr]) }
                            })
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let upstream: Uri = "http://adaptive-socks-target.test".parse().unwrap();

                        for path in ["/h1", "/h2"] {
                            let response = client
                                .forward(
                                    Request::builder()
                                        .uri(path)
                                        .header(http::header::HOST, "downstream.test")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                                .upstream(upstream.clone())
                                .adaptive_h2c()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.version(), Version::HTTP_11);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                    })
                    .unwrap();

                    assert_eq!(resolution_count.load(Ordering::SeqCst), 2);
                    assert_eq!(h2_counter.requests(), 1);
                }

                #[test]
                fn force_addr_overrides_http_proxy_tunnel_destination() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();
                        let response = client
                            .get("http://unresolvable-force-addr.invalid:1/forced")
                            .unwrap()
                            .force_addr(target.addr)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    proxy.assert_single_connect(&target.addr.to_string(), None);
                }

                #[test]
                fn proxy_endpoint_falls_back_to_second_resolved_address() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();
                    let unavailable_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let unavailable_addr = unavailable_listener.local_addr().unwrap();
                    drop(unavailable_listener);

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http("http://proxy.test:8080").unwrap())
                            .resolve_to_addrs("proxy.test", &[unavailable_addr, proxy.addr])
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/proxy-address-fallback", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn http_proxy_endpoint_falls_back_after_connect_transport_failure() {
                    let target = H1Server::spawn(hello);
                    let (_closing_thread, closing_addr, closing_connections) =
                        spawn_closing_proxy_endpoint();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http("http://proxy.test:8080").unwrap())
                            .resolve_to_addrs("proxy.test", &[closing_addr, proxy.addr])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/post-tcp-connect-fallback", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(closing_connections.load(Ordering::SeqCst), 1);
                    assert_eq!(proxy.connection_count(), 1);
                }

                #[test]
                fn failed_socks5_proxy_endpoint_is_not_retried_for_next_target() {
                    let target = H1Server::spawn(hello);
                    let rejected_target = SocketAddr::from(([0, 0, 0, 0], 0));
                    let (_closing_thread, closing_addr, closing_connections) =
                        spawn_closing_proxy_endpoint();
                    let proxy = Socks5ProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5("socks5://proxy.test:1080").unwrap())
                            .resolve_to_addrs("proxy.test", &[closing_addr, proxy.addr])
                            .resolve_to_addrs("target.test", &[rejected_target, target.addr])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!(
                                "http://target.test:{}/persistent-proxy-fallback",
                                target.addr.port()
                            ))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(
                        closing_connections.load(Ordering::SeqCst),
                        1,
                        "failed first-proxy endpoints must stay excluded across target fallback"
                    );
                }

                #[test]
                fn http10_connect_response() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn_http10();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/http10-connect", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn two_http_proxy_hops_each_connect_before_origin_bytes() {
                    let target = H1Server::spawn(hello);
                    let second = ConnectProxyFixture::spawn();
                    let first = ConnectProxyFixture::spawn();
                    let chain = ProxyChain::new(vec![
                        ProxyConfig::http(&first.url()).unwrap(),
                        ProxyConfig::http(&second.url()).unwrap(),
                    ]);

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy_chain(chain)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/two-http-proxies", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    first.assert_single_connect(&second.addr.to_string(), None);
                    second.assert_single_connect(&target.addr.to_string(), None);
                }

                #[test]
                fn socks5_proxy_with_keepalive_and_fast_open() {
                    let target = H1Server::spawn(hello);
                    let socks = Socks5ProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5(&format!("socks5://{}", socks.addr)).unwrap())
                            .tcp_keepalive(Duration::from_secs(30))
                            .tcp_keepalive_interval(Duration::from_secs(10))
                            .tcp_keepalive_retries(3)
                            .tcp_fast_open(true)
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://127.0.0.1:{}/", target.addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn http_proxy_connection_reuse() {
                    let target = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(5)
                            .build()
                            .unwrap();

                        for path in ["/first", "/second"] {
                            let resp = client
                                .get(&format!("http://{}{path}", target.addr))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        proxy.connection_count(),
                        1,
                        "same target should reuse the CONNECT tunnel"
                    );
                }

                #[test]
                fn socks4_proxy_with_tcp_options() {
                    let target = H1Server::spawn(hello);
                    let (_proxy_thread, socks4_addr) = spawn_socks4_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks4(&format!("socks4://{socks4_addr}")).unwrap())
                            .tcp_keepalive(Duration::from_secs(30))
                            .tcp_fast_open(true)
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://127.0.0.1:{}/", target.addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            pub mod tls {
                use std::sync::Arc;
                use std::sync::atomic::Ordering;
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{ProxyChain, ProxyConfig};
                use aioduct_test_server::h1::{H1Server, hello};
                use aioduct_test_support::mixed_chain;
                use bytes::Bytes;
                use futures_util::StreamExt as _;
                use http::{Method, Request, StatusCode, Uri, Version};
                use http_body_util::Full;

                use super::super::super::{
                    EXPECTED_PROXY_AUTH, HttpsProxyFixture, LiveProxyPhaseObserver, ProxyDetail,
                    ProxyDetailObserver, spawn_closing_proxy_endpoint, spawn_closing_server,
                    spawn_rejecting_connect_proxy, spawn_stalled_https_proxy, spawn_tls_h1_origin,
                    spawn_tls_h2_origin, spawn_tls_origin_aborting_before_http,
                    spawn_unknown_alpn_origin_probe,
                };
                use crate::proxy::multi_runtime::{ConnectProxyFixture, Socks5ProxyFixture};

                #[test]
                fn connect_tunnel_detects_407_and_sends_proxy_auth_https() {
                    let (_thread, proxy_addr, recorded) = spawn_rejecting_connect_proxy();
                    let targets = [
                        ("https://origin.test/path", "origin.test:443"),
                        ("https://origin.test:8443/path", "origin.test:8443"),
                    ];

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let unauthed = Client::builder()
                            .proxy(ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        for &(url, target) in &targets {
                            let err = unauthed.get(url).unwrap().send().await.unwrap_err();
                            assert!(err.to_string().contains("407"), "{err:?}");
                            let parts = recorded.lock().unwrap().pop().unwrap();
                            assert_eq!(parts.method, Method::CONNECT);
                            assert_eq!(parts.uri, target);
                        }

                        let authed = Client::builder()
                            .proxy(
                                ProxyConfig::http(&format!("http://{proxy_addr}"))
                                    .unwrap()
                                    .basic_auth("Aladdin", "open sesame"),
                            )
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        for &(url, target) in &targets {
                            let _ = authed.get(url).unwrap().send().await.unwrap_err();
                            let parts = recorded.lock().unwrap().pop().unwrap();
                            assert_eq!(parts.method, Method::CONNECT);
                            assert_eq!(parts.uri, target);
                            assert_eq!(
                                parts.headers[http::header::PROXY_AUTHORIZATION],
                                EXPECTED_PROXY_AUTH
                            );
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn socks5_origin_tls_io_fallback() {
                    let (_closing_thread, closing_addr) = spawn_closing_server();
                    let (_healthy_thread, healthy_addr, healthy_cert) =
                        spawn_tls_h1_origin(Vec::new());
                    let socks = Socks5ProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&healthy_cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::socks5(&format!("socks5://{}", socks.addr)).unwrap())
                            .resolve_to_addrs("localhost", &[closing_addr, healthy_addr])
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get("https://localhost/post-tunnel-io-fallback")
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "hello tls");
                    })
                    .unwrap();
                }

                #[test]
                fn socks5_second_proxy_tls_io_fallback() {
                    let origin = H1Server::spawn(hello);
                    let (_closing_thread, closing_addr) = spawn_closing_server();
                    let second_proxy = HttpsProxyFixture::spawn();
                    let first_proxy = Socks5ProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&second_proxy.cert),
                        );
                        let chain = ProxyChain::new(vec![
                            ProxyConfig::socks5(&format!("socks5://{}", first_proxy.addr)).unwrap(),
                            ProxyConfig::https(&format!(
                                "https://localhost:{}",
                                second_proxy.addr.port()
                            ))
                            .unwrap(),
                        ]);
                        let client = Client::builder()
                            .tls(connector)
                            .proxy_chain(chain)
                            .resolve_to_addrs("localhost", &[closing_addr, second_proxy.addr])
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/second-proxy-tls-fallback", origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn unknown_origin_alpn_is_rejected_inside_connect_tunnel_before_http_bytes() {
                    let (_origin_thread, target_addr, target_cert, read_rx) =
                        spawn_unknown_alpn_origin_probe();
                    let proxy = ConnectProxyFixture::spawn();
                    let mut client_config =
                        aioduct_test_server::tls::make_client_config(&target_cert);
                    Arc::get_mut(&mut client_config).unwrap().alpn_protocols =
                        vec![b"custom-proto".to_vec()];

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(client_config);
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let error = client
                            .get(&format!(
                                "https://localhost:{}/unknown-alpn",
                                target_addr.port()
                            ))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            error.to_string().contains("custom-proto"),
                            "unexpected tunneled unknown-ALPN error: {error}"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        read_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                        0,
                        "dispatch sent HTTP bytes through CONNECT after unknown ALPN"
                    );
                }

                #[test]
                fn adaptive_h2c_uses_normal_alpn_for_proxied_https_h1_origin() {
                    let (_origin_thread, target_addr, target_cert) =
                        spawn_tls_h1_origin(vec![b"http/1.1".to_vec()]);
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&target_cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();
                        let response = client
                            .forward(
                                Request::builder()
                                    .uri("/proxied-https-h1")
                                    .header(http::header::HOST, "downstream.test")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                            .upstream(
                                format!("https://localhost:{}", target_addr.port())
                                    .parse::<Uri>()
                                    .unwrap(),
                            )
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "hello tls");
                    })
                    .unwrap();

                    assert_eq!(
                        proxy.connection_count(),
                        1,
                        "proxied HTTPS must use one ALPN-negotiated tunnel, not an h2c probe and fallback"
                    );
                }

                #[test]
                fn adaptive_h2c_uses_normal_alpn_for_proxied_https_h2_origin() {
                    let (_origin_thread, target_addr, target_cert) = spawn_tls_h2_origin();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&target_cert),
                        );
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .observer(observer.clone())
                            .build()
                            .unwrap();
                        let response = client
                            .forward(
                                Request::builder()
                                    .uri("/proxied-https-h2")
                                    .header(http::header::HOST, "downstream.test")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                            .upstream(
                                format!("https://localhost:{}", target_addr.port())
                                    .parse::<Uri>()
                                    .unwrap(),
                            )
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "hello tls");
                        assert_eq!(observer.details(), [ProxyDetail::Tcp, ProxyDetail::Tls]);
                    })
                    .unwrap();

                    assert_eq!(proxy.connection_count(), 1);
                }

                #[test]
                fn https_proxy_endpoint_falls_back_after_tls_transport_failure() {
                    let target = H1Server::spawn(hello);
                    let (_closing_thread, closing_addr, closing_connections) =
                        spawn_closing_proxy_endpoint();
                    let proxy = HttpsProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&proxy.cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::https("https://localhost:8443").unwrap())
                            .resolve_to_addrs("localhost", &[closing_addr, proxy.addr])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/post-tcp-tls-fallback", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(closing_connections.load(Ordering::SeqCst), 1);
                    assert_eq!(proxy.connections.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn https_proxy_negotiates_http1() {
                    let target = H1Server::spawn(hello);
                    let proxy = HttpsProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&proxy.cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://localhost:{}",
                                    proxy.addr.port()
                                ))
                                .unwrap(),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/https-proxy", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert!(proxy.connections.load(Ordering::SeqCst) >= 1);
                }

                #[test]
                fn https_proxy_uses_configured_client_identity() {
                    aioduct_test_server::tls::install_crypto_provider();
                    let target = H1Server::spawn(hello);
                    let client_certificate =
                        rcgen::generate_simple_self_signed(vec!["proxy-client.test".into()])
                            .unwrap();
                    let client_certificate_der = rustls::pki_types::CertificateDer::from(
                        client_certificate.cert.der().to_vec(),
                    );
                    let mut identity_pem = client_certificate.cert.pem();
                    identity_pem.push_str(&client_certificate.signing_key.serialize_pem());
                    let identity = aioduct::tls::Identity::from_pem(identity_pem.as_bytes()).unwrap();
                    let proxy =
                        HttpsProxyFixture::spawn_observing_client_certificate(client_certificate_der);

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[aioduct::tls::Certificate::from_der(
                                proxy.cert.to_vec(),
                            )])
                            .identity(identity)
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://localhost:{}",
                                    proxy.addr.port()
                                ))
                                .unwrap(),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/proxy-client-identity", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert!(
                        proxy.client_certificate_seen.load(Ordering::SeqCst),
                        "configured client identity was not presented to the HTTPS proxy"
                    );
                }

                #[test]
                fn https_proxy_without_alpn_defaults_to_http1() {
                    let target = H1Server::spawn(hello);
                    let proxy = HttpsProxyFixture::spawn_without_alpn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&proxy.cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://localhost:{}",
                                    proxy.addr.port()
                                ))
                                .unwrap(),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/https-proxy-no-alpn", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(proxy.connections.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn proxied_origin_tls_observer_preserves_missing_alpn() {
                    let (_origin_thread, target_addr, target_cert) =
                        spawn_tls_h1_origin(Vec::new());
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&target_cert),
                        );
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!(
                                "https://localhost:{}/missing-alpn",
                                target_addr.port()
                            ))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "hello tls");
                        assert_eq!(observer.details(), [ProxyDetail::Tcp, ProxyDetail::Tls]);
                    })
                    .unwrap();
                }

                #[test]
                fn proxied_origin_tls_observer_fires_before_http_handshake_failure() {
                    let (_origin_thread, target_addr, target_cert) =
                        spawn_tls_origin_aborting_before_http();
                    let proxy = ConnectProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&target_cert),
                        );
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        client
                            .get(&format!(
                                "https://localhost:{}/http-handshake-abort",
                                target_addr.port()
                            ))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        let details = observer.details();
                        assert!(
                            details.starts_with(&[ProxyDetail::Tcp, ProxyDetail::Tls]),
                            "origin TLS completion must be observable before HTTP setup fails: {details:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn https_proxy_tcp_observer_fires_before_proxy_tls_stalls() {
                    let (_proxy_thread, proxy_addr, release) = spawn_stalled_https_proxy();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let (phase_tx, mut phase_rx) = futures_channel::mpsc::unbounded();
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://127.0.0.1:{}",
                                    proxy_addr.port()
                                ))
                                .unwrap(),
                            )
                            .observer(LiveProxyPhaseObserver(phase_tx))
                            .connect_timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let mut request = std::pin::pin!(
                            client
                                .get("http://origin.test/proxy-tls-stall")
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                        );
                        let recv_phase = std::pin::pin!(async {
                            let recv = std::pin::pin!(phase_rx.next());
                            let timeout = std::pin::pin!(
                                <$runtime as RuntimeCompletion>::sleep(Duration::from_secs(1))
                            );
                            match futures_util::future::select(recv, timeout).await {
                                futures_util::future::Either::Left((phase, _)) => phase.unwrap(),
                                futures_util::future::Either::Right(_) => {
                                    panic!("proxy TCP observer event was buffered behind proxy TLS")
                                }
                            }
                        });

                        let phase = match futures_util::future::select(&mut request, recv_phase)
                            .await
                        {
                            futures_util::future::Either::Left((result, _)) => {
                                panic!("request completed before proxy TLS resumed: {result:?}")
                            }
                            futures_util::future::Either::Right((phase, _)) => phase,
                        };
                        assert_eq!(phase, ProxyDetail::Tcp);

                        release.notify_one();
                        assert!(request.await.is_err());
                    })
                    .unwrap();
                }

                #[test]
                fn https_proxy_observer_fires_before_origin_tls_failure() {
                    let (_target_thread, target_addr) = spawn_closing_server();
                    let proxy = HttpsProxyFixture::spawn();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&proxy.cert),
                        );
                        let observer = ProxyDetailObserver::default();
                        let client = Client::builder()
                            .tls(connector)
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://localhost:{}",
                                    proxy.addr.port()
                                ))
                                .unwrap(),
                            )
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        client
                            .get(&format!("https://{target_addr}/fails-during-origin-tls"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        let details = observer.details();
                        assert!(
                            details.contains(&ProxyDetail::Tcp),
                            "missing proxy TCP phase after origin TLS failure: {details:?}"
                        );
                        assert!(
                            details.contains(&ProxyDetail::Tls),
                            "missing proxy TLS phase after origin TLS failure: {details:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn two_https_proxy_hops_negotiate_h1_and_connect_plain_origin() {
                    let target = H1Server::spawn(hello);
                    let second = HttpsProxyFixture::spawn();
                    let first = HttpsProxyFixture::spawn();
                    let mut roots = rustls::RootCertStore::empty();
                    roots.add(first.cert.clone()).unwrap();
                    roots.add(second.cert.clone()).unwrap();
                    let mut config = rustls::ClientConfig::builder_with_provider(
                        aioduct_test_server::tls::crypto_provider(),
                    )
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                    let connector = aioduct::tls::RustlsConnector::new(Arc::new(config));
                    let chain = ProxyChain::new(vec![
                        ProxyConfig::https(&format!("https://localhost:{}", first.addr.port()))
                            .unwrap(),
                        ProxyConfig::https(&format!("https://localhost:{}", second.addr.port()))
                            .unwrap(),
                    ]);

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(connector)
                            .proxy_chain(chain)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/two-https-proxies", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert!(
                        first
                            .connect_targets
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|t| t == &format!("localhost:{}", second.addr.port())),
                        "first HTTPS proxy did not CONNECT to the second proxy"
                    );
                    assert!(
                        second
                            .connect_targets
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|t| t == &target.addr.to_string()),
                        "second HTTPS proxy did not CONNECT to the origin"
                    );
                }

                fn assert_mixed_chain(
                    first: mixed_chain::ProxyKind,
                    second: mixed_chain::ProxyKind,
                    origin_protocol: mixed_chain::OriginProtocol,
                ) {
                    use mixed_chain::{
                        FIRST_PROXY_HOST, LiveMixedProxyChain, ORIGIN_HOST, SECOND_PROXY_HOST,
                    };

                    let fixture =
                        LiveMixedProxyChain::start_with_origin(first, second, origin_protocol);
                    let connector = aioduct::tls::RustlsConnector::new(
                        mixed_chain::client_config_trusting(fixture.certificates()),
                    );
                    let first_proxy = fixture.first_proxy();
                    let second_proxy = fixture.second_proxy();
                    let first_addr = fixture.first_addr();
                    let second_addr = fixture.second_addr();
                    let origin_addr = fixture.origin_addr();
                    let origin_url = fixture.origin_url();

                    <$runtime as RuntimeCompletion>::block_on(Box::pin(async move {
                        let client = Client::builder()
                            .tls(connector)
                            .proxy_chain(ProxyChain::new(vec![first_proxy, second_proxy]))
                            .resolve(FIRST_PROXY_HOST, first_addr)
                            .resolve(SECOND_PROXY_HOST, second_addr)
                            .resolve(ORIGIN_HOST, origin_addr)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin_url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap_or_else(|error| {
                                panic!(
                                    "{first:?} -> {second:?} via {origin_protocol:?} failed: {error}"
                                )
                            });
                        assert_eq!(response.text().await.unwrap(), "mixed-chain-ok");
                    }))
                    .unwrap();

                    fixture.assert_wire_order();
                }

                #[test]
                fn all_two_hop_proxy_pairs_execute_in_wire_order() {
                    let cases = mixed_chain::ordered_proxy_pairs();
                    mixed_chain::assert_complete_ordered_pairs(&cases);
                    for (first, second) in cases {
                        assert_mixed_chain(first, second, mixed_chain::OriginProtocol::Http1);
                    }
                }

                #[test]
                fn chained_https_origins_negotiate_h1_and_h2_for_all_proxy_pairs() {
                    let cases = mixed_chain::ordered_proxy_pairs();
                    mixed_chain::assert_complete_ordered_pairs(&cases);
                    assert!(
                        cases.contains(&(
                            mixed_chain::ProxyKind::Https,
                            mixed_chain::ProxyKind::Https
                        )),
                        "HTTPS origin matrix must include HTTPS -> HTTPS -> HTTPS triple TLS"
                    );
                    for protocol in [
                        mixed_chain::OriginProtocol::HttpsHttp1,
                        mixed_chain::OriginProtocol::HttpsHttp2,
                    ] {
                        for &(first, second) in &cases {
                            assert_mixed_chain(first, second, protocol);
                        }
                    }
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    proxy_extended_contract!(tokio, aioduct::runtime::TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    proxy_extended_contract!(smol, aioduct::runtime::SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    proxy_extended_contract!(compio, aioduct::runtime::CompioRuntime, CompioClient);
}

#[cfg(all(feature = "rustls", feature = "rustls-aws-lc-rs"))]
mod aws_lc_rs_ech {
    use std::sync::Arc;

    fn ech_grease_connector() -> aioduct::tls::RustlsConnector {
        use rustls::crypto::hpke::Hpke as _;

        let hpke = rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_128;
        let (placeholder_key, _) = hpke.generate_key_pair().expect("HPKE key pair");
        let ech_mode = rustls::client::EchMode::Grease(rustls::client::EchGreaseConfig::new(
            hpke,
            placeholder_key,
        ));
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(ech_mode)
        .expect("ECH config")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        aioduct::tls::RustlsConnector::new(Arc::new(config))
    }

    macro_rules! ech_preflight_suite {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident, $connector:ident) => {
            mod $name {
                use std::io;
                use std::net::SocketAddr;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicUsize, Ordering};

                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{
                    RuntimeCompletion, TransportLifetime, $connector, $runtime,
                };
                use aioduct::{HttpEngine, NoopObserver, ProxyChain, ProxyConfig, $mode};

                use super::ech_grease_connector;

                #[derive(Clone, Default)]
                struct EchPreflightConnector {
                    attempts: Arc<AtomicUsize>,
                }

                impl $connector for EchPreflightConnector {
                    type Stream = <TcpConnector as $connector>::Stream;

                    async fn connect(
                        &self,
                        _addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        self.attempts.fetch_add(1, Ordering::SeqCst);
                        lifetime.finish(Ok(()));
                        Err(io::Error::other("ECH preflight reached the connector"))
                    }
                }

                #[test]
                fn ech_https_proxy_hops_fail_before_dns_or_connector_io() {
                    for https_hop in 0..2 {
                        let resolver_attempts = Arc::new(AtomicUsize::new(0));
                        let resolver_counter = Arc::clone(&resolver_attempts);
                        let connector = EchPreflightConnector::default();
                        let proxies = if https_hop == 0 {
                            vec![
                                ProxyConfig::https("https://first-proxy.test:8443").unwrap(),
                                ProxyConfig::http("http://second-proxy.test:8080").unwrap(),
                            ]
                        } else {
                            vec![
                                ProxyConfig::http("http://first-proxy.test:8080").unwrap(),
                                ProxyConfig::https("https://second-proxy.test:8443").unwrap(),
                            ]
                        };
                        let error = $runtime::block_on(async {
                            let client = HttpEngine::<
                                $runtime,
                                EchPreflightConnector,
                                NoopObserver,
                                $mode,
                            >::builder_with_connector(
                                connector.clone()
                            )
                            .tls(ech_grease_connector())
                            .proxy_chain(ProxyChain::new(proxies))
                            .resolver(move |_request: aioduct::ResolveRequest| {
                                resolver_counter.fetch_add(1, Ordering::SeqCst);
                                async { Ok(vec!["127.0.0.1:9".parse().unwrap()]) }
                            })
                            .build()
                            .unwrap();

                            client
                                .get("http://origin.test/ech-preflight")
                                .unwrap()
                                .send()
                                .await
                                .unwrap_err()
                        })
                        .unwrap();

                        assert!(
                            error
                                .to_string()
                                .contains("cannot inherit an ECH-enabled origin configuration"),
                            "unexpected ECH preflight error for hop {https_hop}: {error}"
                        );
                        assert_eq!(resolver_attempts.load(Ordering::SeqCst), 0);
                        assert_eq!(connector.attempts.load(Ordering::SeqCst), 0);
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    ech_preflight_suite!(tokio, TokioRuntime, tokio_rt, SendMode, ConnectorSend);

    #[cfg(feature = "smol")]
    ech_preflight_suite!(smol, SmolRuntime, smol_rt, SendMode, ConnectorSend);

    #[cfg(feature = "compio")]
    ech_preflight_suite!(compio, CompioRuntime, compio_rt, LocalMode, ConnectorLocal);
}
