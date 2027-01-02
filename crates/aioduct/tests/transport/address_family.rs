use std::io;

use aioduct::{Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion};

/// A resolver that always returns a fixed mixed IPv6/IPv4 address list,
/// regardless of host, so address-family filtering can be tested directly.
struct MixedResolver;

impl Resolve for MixedResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let port = request.port;
        ResolvePlan::ready(Ok(vec![
            format!("[::1]:{port}").parse().unwrap(),
            format!("10.0.0.1:{port}").parse().unwrap(),
            format!("[::2]:{port}").parse().unwrap(),
            format!("10.0.0.2:{port}").parse().unwrap(),
        ]))
    }
}

struct FailingResolver;

impl Resolve for FailingResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::ready(Err(io::Error::other(format!(
            "unexpected resolve for {}",
            request.host
        ))
        .into()))
    }
}

struct V6Only;

impl Resolve for V6Only {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::ready(Ok(vec![format!("[::1]:{}", request.port).parse().unwrap()]))
    }
}

macro_rules! address_family_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        pub mod $name {
            pub mod core {
                use aioduct::address_family::AddressFamily;
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::{
                    FailingResolver, MixedResolver, RuntimeCompletion, V6Only,
                };

                fn client_with(family: AddressFamily) -> Client {
                    Client::builder()
                        .resolver(MixedResolver)
                        .address_family(family)
                        .build()
                        .unwrap()
                }

                #[test]
                fn address_family_any_keeps_all() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::Any)
                            .resolve_all("example.com", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 4);
                    })
                    .unwrap();
                }

                #[test]
                fn address_family_ipv4_only_filters_ipv6() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::Ipv4Only)
                            .resolve_all("example.com", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 2);
                        assert!(addrs.iter().all(|a| a.is_ipv4()));
                    })
                    .unwrap();
                }

                #[test]
                fn address_family_ipv6_only_filters_ipv4() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::Ipv6Only)
                            .resolve_all("example.com", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 2);
                        assert!(addrs.iter().all(|a| a.is_ipv6()));
                    })
                    .unwrap();
                }

                #[test]
                fn address_family_prefer_ipv4_orders_v4_first() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::PreferIpv4)
                            .resolve_all("example.com", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 4);
                        assert!(addrs[0].is_ipv4());
                        assert!(addrs[1].is_ipv4());
                        assert!(addrs[2].is_ipv6());
                        assert!(addrs[3].is_ipv6());
                    })
                    .unwrap();
                }

                #[test]
                fn address_family_prefer_ipv6_orders_v6_first() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::PreferIpv6)
                            .resolve_all("example.com", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 4);
                        assert!(addrs[0].is_ipv6());
                        assert!(addrs[1].is_ipv6());
                        assert!(addrs[2].is_ipv4());
                        assert!(addrs[3].is_ipv4());
                    })
                    .unwrap();
                }

                /// An IP-literal request host bypasses the family filter: requesting an IPv4
                /// literal under Ipv6Only still resolves to that literal rather than being
                /// dropped. (An explicit literal is the caller's deliberate choice.)
                #[test]
                fn ip_literal_bypasses_address_family() {
                    $runtime::block_on(async {
                        let addrs = client_with(AddressFamily::Ipv6Only)
                            .resolve_all("10.0.0.9", 80)
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 1);
                        assert!(addrs[0].is_ipv4());
                    })
                    .unwrap();
                }

                #[test]
                fn ipv4_literal_bypasses_custom_resolver() {
                    $runtime::block_on(async {
                        let client = Client::builder().resolver(FailingResolver).build().unwrap();

                        let addrs = client.resolve_all("127.0.0.1", 8080).await.unwrap();

                        assert_eq!(addrs, vec!["127.0.0.1:8080".parse().unwrap()]);
                    })
                    .unwrap();
                }

                #[test]
                fn bare_ipv6_literal_bypasses_custom_resolver() {
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(FailingResolver)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let addrs = client.resolve_all("::1", 8080).await.unwrap();

                        assert_eq!(addrs, vec!["[::1]:8080".parse().unwrap()]);
                    })
                    .unwrap();
                }

                /// When filtering removes every address, resolution fails with a clear error
                /// rather than handing an empty list to the connector.
                #[test]
                fn address_family_only_with_no_match_errors() {
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(V6Only)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let result = client.resolve_all("example.com", 80).await;
                        assert!(result.is_err(), "filtering to empty should error");
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    address_family_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    address_family_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    address_family_contract!(compio, CompioRuntime, CompioClient);
}
