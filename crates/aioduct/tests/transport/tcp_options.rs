use std::convert::Infallible;
use std::net::SocketAddr;

use aioduct::{Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;

struct MultiResolver {
    addrs: Vec<SocketAddr>,
}

impl Resolve for MultiResolver {
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::ready(Ok(self.addrs.clone()))
    }
}

macro_rules! tcp_options_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        pub mod $name {
            pub mod core {
                use std::net::{IpAddr, Ipv4Addr, SocketAddr};
                use std::time::Duration;

                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::{
                    Bytes, Full, H1Server, Infallible, MultiResolver, Response, RuntimeCompletion,
                    StatusCode, hello,
                };

                #[test]
                fn tcp_fast_open_direct() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;

                    $runtime::block_on(async {
                        let client = Client::builder().tcp_fast_open(true).build().unwrap();
                        let resp = client
                            .get(&format!("http://{addr}/"))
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
                fn test_local_address_binding() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{addr}/"))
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
                fn test_happy_eyeballs_multi_addrs_integration() {
                    let server = H1Server::spawn(|_req| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("he-ok"))))
                    });
                    let good_addr = server.addr;
                    let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(MultiResolver {
                                addrs: vec![bad_addr, good_addr],
                            })
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://multi.example.com:{}/", good_addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "he-ok");
                    })
                    .unwrap();
                }

                // Happy Eyeballs should work even when local_address is set.
                #[test]
                fn happy_eyeballs_works_with_local_address() {
                    let server = H1Server::spawn(|_req| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("he-local-ok"))))
                    });
                    let good_addr = server.addr;
                    let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
                            .resolver(MultiResolver {
                                addrs: vec![bad_addr, good_addr],
                            })
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://multi.example.com:{}/", good_addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(
                            resp.text().await.unwrap(),
                            "he-local-ok",
                            "Happy Eyeballs should try bad_addr then succeed on good_addr even with local_address set"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    tcp_options_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    tcp_options_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    tcp_options_contract!(compio, CompioRuntime, CompioClient);
}
