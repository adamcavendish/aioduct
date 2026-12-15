use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::{
    AddressFamily, FallbackResolver, HttpClient, RequestBuilderExt, Resolve, ResolveRequest,
    ResponseExt, RuntimeCompletion, StaticResolver, SystemResolver,
};
use aioduct_test_server::h1::{H1Server, hello};

fn localhost(server: &H1Server) -> String {
    format!("http://localhost:{}/", server.addr.port())
}

async fn fetch_localhost(client: impl HttpClient) {
    let server = H1Server::spawn(hello);
    let response = client
        .get(&localhost(&server))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "hello aioduct");
}

fn counting_resolver(addr: SocketAddr) -> (impl Resolve, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let resolver = move |_: ResolveRequest| {
        observed.fetch_add(1, Ordering::Relaxed);
        async move { Ok(vec![addr]) }
    };
    (resolver, calls)
}

fn spawn_forced_server() -> H1Server {
    H1Server::spawn(|_| async {
        Ok(hyper::Response::new(http_body_util::Full::new(
            bytes::Bytes::from("forced"),
        )))
    })
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_dns_contract {
    ($name:ident, $runtime:ident, $client:ident, $blocking:ident) => {
        mod $name {
            mod core {
                use super::super::super::{
                    AddressFamily, Duration, FallbackResolver, H1Server, Ordering,
                    RuntimeCompletion, StaticResolver, SystemResolver, counting_resolver,
                    fetch_localhost, hello, localhost, spawn_forced_server,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client;

                #[test]
                fn default_resolver_reaches_localhost() {
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        fetch_localhost(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn static_miss_uses_runtime_default() {
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolve("other.test", "127.0.0.1:1".parse().unwrap())
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        fetch_localhost(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn explicit_system_resolver_reaches_localhost() {
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(SystemResolver)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        fetch_localhost(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn nested_system_resolver_reaches_localhost() {
                    $runtime::block_on(async {
                        let resolver = StaticResolver::with_fallback(FallbackResolver::new(
                            StaticResolver::new(None),
                            SystemResolver,
                        ));
                        let client = $client::builder()
                            .resolver(resolver)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        fetch_localhost(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn literal_and_forced_routes_skip_dns() {
                    $runtime::block_on(async {
                        let server = H1Server::spawn(hello);
                        let (resolver, calls) = counting_resolver(server.addr);
                        let client = $client::builder().resolver(resolver).build().unwrap();
                        let literal = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(literal.text().await.unwrap(), "hello aioduct");
                        let forced = client
                            .get("http://forced.test/")
                            .unwrap()
                            .force_addr(server.addr)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(forced.status(), http::StatusCode::OK);
                        assert_eq!(forced.text().await.unwrap(), "hello aioduct");
                        assert_eq!(calls.load(Ordering::Relaxed), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn resolve_all_then_force_chosen_address() {
                    $runtime::block_on(async {
                        let server = H1Server::spawn(hello);
                        let client = $client::builder()
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        let addresses = client
                            .resolve_all("localhost", server.addr.port())
                            .await
                            .unwrap();
                        assert!(addresses.contains(&server.addr));
                        let response = client
                            .get(&localhost(&server))
                            .unwrap()
                            .force_addr(addresses[0])
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), http::StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn static_override_precedes_custom_resolver_and_misses_delegate_to_it() {
                    $runtime::block_on(async {
                        let server = H1Server::spawn(hello);
                        let (resolver, calls) = counting_resolver(server.addr);
                        let client = $client::builder()
                            .resolver(resolver)
                            .resolve("static.test", server.addr)
                            .build()
                            .unwrap();
                        for (host, expected) in [("static.test", 0), ("custom.test", 1)] {
                            let response = client
                                .get(&format!("http://{host}/"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.status(), http::StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                            assert_eq!(calls.load(Ordering::Relaxed), expected);
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn forced_connections_do_not_satisfy_ordinary_pool_checkouts() {
                    $runtime::block_on(async {
                        let forced = spawn_forced_server();
                        let resolved = H1Server::spawn(hello);
                        let client = $client::builder()
                            .resolve("pool-route.test", resolved.addr)
                            .build()
                            .unwrap();
                        let url = format!("http://pool-route.test:{}/", resolved.addr.port());
                        let first = client
                            .get(&url)
                            .unwrap()
                            .force_addr(forced.addr)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(first.text().await.unwrap(), "forced");
                        let next = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(next.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn custom_resolver_receives_resolve_request_metadata() {
                    $runtime::block_on(async {
                        let server = H1Server::spawn(hello);
                        let addr = server.addr;
                        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
                        let captured = seen.clone();
                        let client = $client::builder()
                            .address_family(AddressFamily::PreferIpv4)
                            .connect_timeout(Duration::from_secs(5))
                            .resolver(move |request: aioduct::ResolveRequest| {
                                *captured.lock().unwrap() = Some((
                                    request.host,
                                    request.port,
                                    request.address_family,
                                    request.deadline.is_some(),
                                ));
                                async move { Ok(vec![addr]) }
                            })
                            .build()
                            .unwrap();
                        let url = format!("http://metadata.test:{}/", addr.port());
                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.status(), http::StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(
                            seen.lock().unwrap().as_ref(),
                            Some(&(
                                "metadata.test".to_owned(),
                                addr.port(),
                                AddressFamily::PreferIpv4,
                                true,
                            ))
                        );
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "blocking")]
            mod blocking {
                use super::super::super::{AddressFamily, Duration, H1Server, hello, localhost};
                use aioduct::$client;

                #[test]
                fn blocking_default_resolver_reaches_localhost() {
                    let server = H1Server::spawn(hello);
                    let client = $client::builder()
                        .address_family(AddressFamily::Ipv4Only)
                        .timeout(Duration::from_secs(3))
                        .build()
                        .unwrap();
                    let client = aioduct::$blocking::new(client).unwrap();
                    let response = client.get(&localhost(&server)).unwrap().send().unwrap();
                    assert_eq!(response.status(), http::StatusCode::OK);
                    assert_eq!(response.text().unwrap(), "hello aioduct");
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_dns_contract!(tokio, TokioRuntime, TokioClient, BlockingTokioClient);

    #[cfg(feature = "smol")]
    send_dns_contract!(smol, SmolRuntime, SmolClient, BlockingSmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use super::super::super::{
                AddressFamily, Duration, FallbackResolver, H1Server, Ordering, RuntimeCompletion,
                StaticResolver, SystemResolver, counting_resolver, fetch_localhost, hello,
                localhost, spawn_forced_server,
            };
            use aioduct::CompioClient;
            use aioduct::runtime::CompioRuntime;

            #[test]
            fn default_resolver_reaches_localhost() {
                CompioRuntime::block_on(async {
                    let client = CompioClient::builder()
                        .address_family(AddressFamily::Ipv4Only)
                        .timeout(Duration::from_secs(3))
                        .build_local()
                        .unwrap();
                    fetch_localhost(client).await;
                })
                .unwrap();
            }

            #[test]
            fn static_miss_uses_runtime_default() {
                CompioRuntime::block_on(async {
                    let client = CompioClient::builder()
                        .resolve("other.test", "127.0.0.1:1".parse().unwrap())
                        .address_family(AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    fetch_localhost(client).await;
                })
                .unwrap();
            }

            #[test]
            fn explicit_system_resolver_reaches_localhost() {
                CompioRuntime::block_on(async {
                    let client = CompioClient::builder()
                        .resolver(SystemResolver)
                        .address_family(AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    fetch_localhost(client).await;
                })
                .unwrap();
            }

            #[test]
            fn nested_system_resolver_reaches_localhost() {
                CompioRuntime::block_on(async {
                    let resolver = StaticResolver::with_fallback(FallbackResolver::new(
                        StaticResolver::new(None),
                        SystemResolver,
                    ));
                    let client = CompioClient::builder()
                        .resolver(resolver)
                        .address_family(AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    fetch_localhost(client).await;
                })
                .unwrap();
            }

            #[test]
            fn literal_and_forced_routes_skip_dns() {
                CompioRuntime::block_on(async {
                    let server = H1Server::spawn(hello);
                    let (resolver, calls) = counting_resolver(server.addr);
                    let client = CompioClient::builder()
                        .resolver(resolver)
                        .build_local()
                        .unwrap();
                    let literal = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(literal.text().await.unwrap(), "hello aioduct");
                    let forced = client
                        .get_local("http://forced.test/")
                        .unwrap()
                        .force_addr(server.addr)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(forced.status(), http::StatusCode::OK);
                    assert_eq!(forced.text().await.unwrap(), "hello aioduct");
                    assert_eq!(calls.load(Ordering::Relaxed), 0);
                })
                .unwrap();
            }

            #[test]
            fn resolve_all_then_force_chosen_address() {
                CompioRuntime::block_on(async {
                    let server = H1Server::spawn(hello);
                    let client = CompioClient::builder()
                        .address_family(AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    let addresses = client
                        .resolve_all("localhost", server.addr.port())
                        .await
                        .unwrap();
                    assert!(addresses.contains(&server.addr));
                    let response = client
                        .get_local(&localhost(&server))
                        .unwrap()
                        .force_addr(addresses[0])
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), http::StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();
            }

            #[test]
            fn static_override_precedes_custom_resolver_and_misses_delegate_to_it() {
                CompioRuntime::block_on(async {
                    let server = H1Server::spawn(hello);
                    let (resolver, calls) = counting_resolver(server.addr);
                    let client = CompioClient::builder()
                        .resolver(resolver)
                        .resolve("static.test", server.addr)
                        .build_local()
                        .unwrap();
                    for (host, expected) in [("static.test", 0), ("custom.test", 1)] {
                        let response = client
                            .get_local(&format!("http://{host}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), http::StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(calls.load(Ordering::Relaxed), expected);
                    }
                })
                .unwrap();
            }

            #[test]
            fn forced_connections_do_not_satisfy_ordinary_pool_checkouts() {
                CompioRuntime::block_on(async {
                    let forced = spawn_forced_server();
                    let resolved = H1Server::spawn(hello);
                    let client = CompioClient::builder()
                        .resolve("pool-route.test", resolved.addr)
                        .build_local()
                        .unwrap();
                    let url = format!("http://pool-route.test:{}/", resolved.addr.port());
                    let first = client
                        .get_local(&url)
                        .unwrap()
                        .force_addr(forced.addr)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(first.text().await.unwrap(), "forced");
                    let next = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_eq!(next.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();
            }

            #[test]
            fn custom_resolver_receives_resolve_request_metadata() {
                CompioRuntime::block_on(async {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;
                    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
                    let captured = seen.clone();
                    let client = CompioClient::builder()
                        .address_family(AddressFamily::PreferIpv4)
                        .connect_timeout(Duration::from_secs(5))
                        .resolver(move |request: aioduct::ResolveRequest| {
                            *captured.lock().unwrap() = Some((
                                request.host,
                                request.port,
                                request.address_family,
                                request.deadline.is_some(),
                            ));
                            async move { Ok(vec![addr]) }
                        })
                        .build_local()
                        .unwrap();
                    let url = format!("http://metadata.test:{}/", addr.port());
                    let response = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_eq!(response.status(), http::StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    assert_eq!(
                        seen.lock().unwrap().as_ref(),
                        Some(&(
                            "metadata.test".to_owned(),
                            addr.port(),
                            AddressFamily::PreferIpv4,
                            true,
                        ))
                    );
                })
                .unwrap();
            }
        }

        #[cfg(feature = "blocking")]
        mod blocking {
            use super::super::super::{AddressFamily, Duration, H1Server, hello, localhost};
            use aioduct::CompioClient;

            #[test]
            fn blocking_default_resolver_reaches_localhost() {
                let server = H1Server::spawn(hello);
                let client = CompioClient::builder()
                    .address_family(AddressFamily::Ipv4Only)
                    .timeout(Duration::from_secs(3))
                    .build_local()
                    .unwrap();
                let client = aioduct::BlockingCompioClient::new(client).unwrap();
                let response = client.get(&localhost(&server)).unwrap().send().unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(response.text().unwrap(), "hello aioduct");
            }
        }
    }
}
