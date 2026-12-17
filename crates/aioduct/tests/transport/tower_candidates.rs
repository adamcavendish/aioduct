use std::future::{Pending, Ready, pending, ready};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::connector::ConnectInfo;
use aioduct::{ProxyConfig, RuntimeCompletion};
use aioduct_test_server::h1::{H1Server, hello};
use base64::engine::{Engine, general_purpose::STANDARD};
use futures_util::TryFutureExt;
use futures_util::future::{Either, OrElse};
use tower_layer::Layer;
use tower_service::Service;

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<SocketAddr>>>);

impl Seen {
    fn attempts(&self) -> Vec<SocketAddr> {
        self.0.lock().unwrap().clone()
    }
}

impl<S> Layer<S> for Seen {
    type Service = Record<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Record(inner, self.clone())
    }
}

#[derive(Clone)]
struct Record<S>(S, Seen);

type LayerError<T> = Either<Pending<io::Result<T>>, Ready<io::Result<T>>>;

fn process_error<T>(error: io::Error) -> LayerError<T> {
    if error.kind() == io::ErrorKind::HostUnreachable {
        // Hold the refusal past the attempt deadline.
        Either::Left(pending())
    } else {
        Either::Right(ready(Err(io::Error::other(error))))
    }
}

impl<S: Service<ConnectInfo, Error = io::Error>> Service<ConnectInfo> for Record<S> {
    type Response = S::Response;
    type Error = io::Error;
    type Future = Either<
        Ready<io::Result<S::Response>>,
        OrElse<S::Future, LayerError<S::Response>, fn(io::Error) -> LayerError<S::Response>>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, info: ConnectInfo) -> Self::Future {
        assert_eq!(info.uri().host(), Some("race.test"));
        let Seen(log) = &self.1;
        log.lock().unwrap().push(info.addr());
        if info.addr().ip() == std::net::Ipv4Addr::new(127, 0, 0, 2) {
            return Either::Left(ready(Err(io::ErrorKind::ConnectionRefused.into())));
        }
        Either::Right(self.0.call(info).or_else(process_error))
    }
}

fn proxy_for(target: SocketAddr) -> (H1Server, ProxyConfig) {
    let password = aioduct_test_support::random_password();
    let credentials = STANDARD.encode(format!("user:{password}"));
    let proxy = H1Server::connect_proxy(target, format!("Basic {credentials}"));
    let config = ProxyConfig::http(&format!("http://{}", proxy.addr))
        .unwrap()
        .basic_auth("user", &password);
    (proxy, config)
}

macro_rules! candidates {
    ($name:ident, $runtime:ident, $module:ident, $mode:ident, $connector:ident) => {
        mod $name {
            mod tower {
                use std::io;
                use std::net::IpAddr;

                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{TransportLifetime, $connector, $runtime};
                use aioduct::{AioductError, HttpEngine, NoEndpointsReason, NoopObserver, $mode};

                use super::super::super::{
                    Duration, H1Server, RuntimeCompletion, Seen, SocketAddr, hello, proxy_for,
                };

                type Client = HttpEngine<$runtime, CheckBind, NoopObserver, $mode>;

                // Loopback usually chooses the same source IP even without a
                // bind. Verify the actual connector call below the layer.
                #[derive(Clone)]
                struct CheckBind(Option<IpAddr>);

                impl $connector for CheckBind {
                    type Stream = <TcpConnector as $connector>::Stream;

                    async fn connect(
                        &self,
                        addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        assert_eq!(self.0, None);
                        if addr == SocketAddr::from(([127, 0, 0, 3], 80)) {
                            lifetime.finish(Ok(()));
                            return Err(io::ErrorKind::ConnectionRefused.into());
                        }
                        if addr == SocketAddr::from(([127, 0, 0, 4], 80)) {
                            lifetime.finish(Ok(()));
                            return Err(io::ErrorKind::HostUnreachable.into());
                        }
                        TcpConnector.connect(addr, lifetime).await
                    }

                    async fn connect_bound(
                        &self,
                        addr: SocketAddr,
                        local: IpAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        assert_eq!(self.0, Some(local));
                        TcpConnector.connect_bound(addr, local, lifetime).await
                    }
                }

                #[test]
                fn each_direct_candidate_visits_the_layer_once() {
                    let server = H1Server::spawn(hello);
                    $runtime::block_on(async {
                        let first = SocketAddr::from(([127, 0, 0, 2], server.addr.port()));
                        let targets = [first, server.addr];
                        for bound in [false, true] {
                            let seen = Seen::default();
                            let connector = CheckBind(bound.then_some(server.addr.ip()));
                            let mut builder = Client::builder_with_connector(connector)
                                .timeout(Duration::from_secs(4))
                                .resolve_to_addrs("race.test", &targets)
                                .connector_layer(seen.clone());
                            if bound {
                                builder = builder.local_address(server.addr.ip());
                            }
                            let client = builder.build().unwrap();
                            let uri = format!("http://race.test:{}/", server.addr.port());
                            let response = client.get(&uri).unwrap().send().await.unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                            assert_eq!(seen.attempts(), targets);
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn balanced_layer_rejection_does_not_isolate_the_peer() {
                    $runtime::block_on(async {
                        let peer = SocketAddr::from(([127, 0, 0, 2], 80));
                        let seen = Seen::default();
                        let client = Client::builder_with_connector(CheckBind(None))
                            .resolve("race.test", peer)
                            .client_side_load_balancing(Default::default())
                            .connector_layer(seen.clone())
                            .build()
                            .unwrap();
                        for _ in 0..3 {
                            let error = client
                                .get("http://race.test/")
                                .unwrap()
                                .send()
                                .await
                                .unwrap_err();
                            assert_eq!(error.remote_addr(), Some(peer), "{error:?}");
                        }
                        assert_eq!(seen.attempts(), [peer; 3]);
                    })
                    .unwrap();
                }

                #[test]
                fn balanced_layer_wrapping_a_connector_refusal_preserves_isolation() {
                    $runtime::block_on(async {
                        for ip in [3, 4] {
                            let peer = SocketAddr::from(([127, 0, 0, ip], 80));
                            let seen = Seen::default();
                            let client = Client::builder_with_connector(CheckBind(None))
                                .resolve("race.test", peer)
                                .client_side_load_balancing(Default::default())
                                .connect_timeout(Duration::from_millis(100))
                                .connector_layer(seen.clone())
                                .build()
                                .unwrap();
                            let get = || client.get("http://race.test/").unwrap().send();
                            for _ in 0..2 {
                                let error = get().await.unwrap_err();
                                let cause = error.inner().unwrap_or(&error);
                                if ip == 3 {
                                    assert!(matches!(cause, AioductError::Io(e)
                                        if e.kind() == io::ErrorKind::Other), "{error:?}");
                                } else {
                                    assert!(matches!(cause, AioductError::ConnectTimeout), "{error:?}");
                                }
                            }
                            let error = get().await.unwrap_err();
                            assert!(matches!(error.inner().unwrap_or(&error),
                                AioductError::NoAvailableEndpoints { reason: NoEndpointsReason::AllIsolated }
                            ), "{error:?}");
                            assert_eq!(seen.attempts(), [peer; 2]);
                        }
                    }).unwrap();
                }

                #[test]
                fn balanced_dials_visit_the_layer_and_never_redial_a_warm_sender() {
                    let server = H1Server::spawn(hello);
                    $runtime::block_on(async {
                        let failed = SocketAddr::from(([127, 0, 0, 2], server.addr.port()));
                        let seen = Seen::default();
                        let client = Client::builder_with_connector(CheckBind(None))
                            .timeout(Duration::from_secs(4))
                            .resolve_to_addrs("race.test", &[failed, server.addr])
                            .client_side_load_balancing(Default::default())
                            .connector_layer(seen.clone())
                            .build()
                            .unwrap();
                        for _ in 0..2 {
                            let response = client
                                .get("http://race.test/")
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                        // The initial cursor can choose either address. By the
                        // second request the cold member must have been tried.
                        let attempts = seen.attempts();
                        assert!(attempts.contains(&failed));
                        assert_eq!(
                            attempts.iter().filter(|&&addr| addr == server.addr).count(),
                            1
                        );
                        assert_eq!(server.counter.requests(), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn a_proxy_hop_bypasses_the_direct_connector_layer() {
                    let server = H1Server::spawn(hello);
                    let (proxy, config) = proxy_for(server.addr);
                    $runtime::block_on(async {
                        let seen = Seen::default();
                        let client = Client::builder_with_connector(CheckBind(None))
                            .timeout(Duration::from_secs(4))
                            .proxy(config)
                            .connector_layer(seen.clone())
                            .build()
                            .unwrap();
                        let uri = format!("http://{}/", server.addr);
                        let response = client.get(&uri).unwrap().send().await.unwrap();
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(proxy.counter.requests(), 1);
                        assert!(seen.attempts().is_empty());
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    candidates!(tokio, TokioRuntime, tokio_rt, SendMode, ConnectorSend);
    #[cfg(feature = "smol")]
    candidates!(smol, SmolRuntime, smol_rt, SendMode, ConnectorSend);
    #[cfg(feature = "compio")]
    candidates!(compio, CompioRuntime, compio_rt, LocalMode, ConnectorLocal);
}
