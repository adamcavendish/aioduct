//! Configure a preferred address family so ordinary balancing would pick A again.
use std::future::pending;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aioduct::RetryConfig;
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h1::{h1_server, h1_server_on_listener};
use aioduct_test_server::h2::{h2_server_on_listener, h2_server_with};
use bytes::Bytes;
use h2::{Error, Reason};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use smol::channel;
use tokio::net::TcpListener;

use super::{Answers, answers, peers, policy};

fn retry() -> RetryConfig {
    RetryConfig::default()
        .max_retries(1)
        .initial_backoff(Duration::ZERO)
}

fn h2_pair() -> [(SocketAddr, ConnectionCounter); 2] {
    h2_pair_with_arrival(|| {})
}

fn h2_pair_with_arrival(
    on_backup: impl Fn() + Clone + Send + 'static,
) -> [(SocketAddr, ConnectionCounter); 2] {
    peers().block_on(async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let primary = h2_server_on_listener(listener, |req| async move {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let response = match parts.uri.path() {
                "/reset" => return Err(Error::from(Reason::CANCEL)),
                "/stall" => return pending().await,
                "/warm" => Response::builder(),
                "/limited" => Response::builder().status(429).header("retry-after", "1"),
                "/unavailable" => Response::builder().status(503).header("retry-after", "1"),
                _ => Response::builder().status(StatusCode::SERVICE_UNAVAILABLE),
            };
            Ok(response.body(Full::new(bytes)).unwrap())
        })
        .await;
        let backup = h2_server_with(move |req| {
            on_backup();
            async move {
                let response = if req.uri().path() == "/redirect" {
                    Response::builder()
                        .status(307)
                        .header("location", "http://other.test/warm")
                } else {
                    Response::builder()
                };
                Ok(response.body(Full::new(Bytes::new())).unwrap())
            }
        })
        .await;
        [primary, backup]
    })
}

#[derive(Clone, Copy)]
enum FirstReply {
    Busy,
    Refuse,
    Challenge,
}

// Either IPv6 peer may be selected first.
// A configured retry must remember both peers when IPv4 is still available.
fn preferred_peers(reply: FirstReply) -> [(SocketAddr, ConnectionCounter); 2] {
    peers().block_on(async {
        let first = Arc::new(AtomicBool::new(true));
        let start = async || {
            let listener = TcpListener::bind("[::1]:0").await.unwrap();
            let first = first.clone();
            h2_server_on_listener(listener, move |req| {
                let initial = first.swap(false, Ordering::Relaxed);
                async move {
                    let response = match (initial, reply) {
                        (true, FirstReply::Refuse) => {
                            return Err(Error::from(Reason::REFUSED_STREAM));
                        }
                        (true, FirstReply::Challenge) => Response::builder().status(401).header(
                            "www-authenticate",
                            r#"Digest realm="jobs", nonce="nonce", qop="auth""#,
                        ),
                        (false, FirstReply::Challenge)
                            if !req.headers().contains_key("authorization") =>
                        {
                            Response::builder().status(StatusCode::BAD_REQUEST)
                        }
                        _ => Response::builder().status(503),
                    };
                    Ok(response.body(Full::new(Bytes::new())).unwrap())
                }
            })
            .await
        };
        [start().await, start().await]
    })
}

// Withdraw and re-add the first sender before it releases its 503. The
// next acquisition must treat that same socket address as untried.
fn rejoining_peer() -> (Answers, SocketAddr, ConnectionCounter, ConnectionCounter) {
    peers().block_on(async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let a = listener.local_addr().unwrap();
        let (b, second) = h1_server().await;
        let (resolver, updates) = answers(&[a, b]);
        let (tx, rx) = channel::bounded(1);
        tx.try_send(updates).unwrap();
        let (_, first) = h1_server_on_listener(listener, move |_| {
            let updates = rx.try_recv().ok();
            async move {
                let mut response = Response::builder();
                if let Some(updates) = updates {
                    updates.published.recv().await.unwrap();
                    updates.replace(&[b]).await;
                    updates.replace(&[a, b]).await;
                    response = response.status(503);
                }
                Ok(response.body(Full::new(Bytes::new())).unwrap())
            }
        })
        .await;
        (resolver, a, first, second)
    })
}

mod contract {
    macro_rules! cases {
        ($name:ident, $runtime:ident, $client:ident, $module:ident, $mode:ident $(, $capability:ident)?) => {
            mod $name {
                mod core {
                    use std::net::SocketAddr;
                    use std::time::Instant;

                    use aioduct::body::StreamingBody;
                    use aioduct::runtime::$module::TcpConnector;
                    use aioduct::runtime::$runtime;
                    use aioduct::{
                        AddressFamily, AioductError, HttpEngineBuilder, NoopObserver, RetryBudget,
                        RetryDecision, RetryOutcome, RuntimeCompletion, TransportKind, $client, $mode,
                    };
                    use aioduct_test_server::h1::{h1_server_on_listener, h1_server_with};
                    use aioduct_test_server::h2::h2_server;
                    use aioduct_test_support::random_password;
                    use bytes::Bytes;
                    use http::{Response, StatusCode, Version};
                    use http_body_util::Full;
                    use smol::channel;
                    use tokio::net::TcpListener;

                    use super::super::super::super::observation::Trace;
                    use super::super::super::{
                        Duration, FirstReply, h2_pair, h2_pair_with_arrival, peers, policy,
                        preferred_peers, rejoining_peer, retry,
                    };

                    fn builder(addrs: &[SocketAddr]) -> HttpEngineBuilder<$runtime, TcpConnector, NoopObserver, $mode> {
                        $client::builder()
                            .resolve_to_addrs("jobs.test", addrs)
                            .resolve_to_addrs("other.test", addrs)
                            .client_side_load_balancing(Default::default())
                            .address_family(AddressFamily::PreferIpv6)
                            .timeout(Duration::from_secs(5))
                            .retry(retry())
                    }

                    fn client(addrs: &[SocketAddr]) -> $client {
                        builder(addrs).build().unwrap()
                    }

                    #[test]
                    fn h1_retries_once_across_two_busy_peers() {
                        let busy = |_| async {
                            Ok(Response::builder().status(503).body(Full::new(Bytes::new())).unwrap())
                        };
                        let (a, first) = peers().block_on(async {
                            let listener = TcpListener::bind("[::1]:0").await.unwrap();
                            h1_server_on_listener(listener, busy).await
                        });
                        let (b, second) = peers().block_on(h1_server_with(busy));
                        $runtime::block_on(async {
                            let client = client(&[a, b]);
                            let response = client.get("http://jobs.test/busy").unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!(response.version(), Version::HTTP_11);
                            assert_eq!(response.remote_addr(), Some(b));
                            assert_eq!((first.requests(), second.requests()), (1, 1));
                        }).unwrap();
                    }

                    #[test]
                    fn retry_remembers_senders_across_status_transport_and_digest_replays() {
                        for reply in [FirstReply::Busy, FirstReply::Refuse, FirstReply::Challenge] {
                            let [(a, first), (b, second)] = preferred_peers(reply);
                            let (c, last) = peers().block_on(h2_server());
                            $runtime::block_on(async {
                                let mut builder = builder(&[a, b, c]);
                                if matches!(reply, FirstReply::Challenge) {
                                    builder = builder.digest_auth("user", random_password());
                                }
                                let client = builder.build().unwrap();
                                let attempts = if matches!(reply, FirstReply::Refuse) { 1 } else { 2 };
                                let budget = RetryBudget::new(attempts, 0);
                                let response = client.get("http://jobs.test/busy").unwrap()
                                    .h2c_prior_knowledge()
                                    .retry(retry().max_retries(attempts).budget(budget.clone()))
                                    .send().await.unwrap();
                                assert_eq!(response.remote_addr(), Some(c));
                                assert_eq!(budget.available(), 0);
                                assert_eq!((first.requests(), second.requests(), last.requests()), (1, 1, 1));
                            }).unwrap();
                        }
                    }

                    #[test]
                    fn redirect_after_retry_does_not_share_peers_between_origins() {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            let client = client(&[a, b]);
                            // A returns 503. B redirects to another origin with the same peers.
                            let response = client.get("http://jobs.test/redirect").unwrap()
                                .h2c_prior_knowledge().send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(a));
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!((first.requests(), second.requests()), (2, 1));
                        }).unwrap();
                    }

                    #[test]
                    fn retry_can_reuse_the_only_eligible_sender_at_capacity() {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            let client = builder(&[a, b]).pool_max_connections_per_key(1).build().unwrap();
                            let response = client.get("http://jobs.test/busy").unwrap()
                                .h2c_prior_knowledge().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!((first.connections(), first.requests(), second.requests()), (1, 2, 0));
                        }).unwrap();
                    }

                    #[test]
                    fn status_retry_changes_peer_without_spending_an_extra_token() {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            let client = client(&[a, b]);
                            let budget = RetryBudget::new(1, 0);
                            let request = || client.get("http://jobs.test/busy").unwrap()
                                .h2c_prior_knowledge().retry(retry().budget(budget.clone()));
                            let response = request().send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(b));
                            assert_eq!(response.status(), StatusCode::OK);
                            response.bytes().await.unwrap();
                            assert_eq!(budget.available(), 0);
                            // A separate request starts with no history. Its empty budget
                            // must keep the 503 even though B has a warm stream.
                            let response = request().send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(a));
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!((first.requests(), second.requests()), (2, 1));
                        }).unwrap();
                    }

                    #[test]
                    fn reused_sender_honors_retry_after_before_switching_peer() {
                        for (path, expected) in [
                            ("limited", StatusCode::TOO_MANY_REQUESTS),
                            ("unavailable", StatusCode::SERVICE_UNAVAILABLE),
                        ] {
                            let (tx, times) = channel::bounded(2);
                            let receipt = tx.clone();
                            let [(a, first), (b, second)] = h2_pair_with_arrival(move || {
                                let _ = receipt.try_send(Instant::now());
                            });
                            $runtime::block_on(async {
                                let client = client(&[a, b]);
                                client.get("http://jobs.test/warm").unwrap()
                                    .h2c_prior_knowledge().send().await.unwrap().bytes().await.unwrap();
                                // Measure from classification of A's response to receipt at B.
                                let policy = retry().classify(move |ctx| {
                                    if ctx.attempt() == 0 {
                                        assert!(matches!(ctx.outcome(), RetryOutcome::Status(s) if *s == expected));
                                        tx.try_send(Instant::now()).unwrap();
                                    }
                                    RetryDecision::UseDefault
                                });
                                let response = client.get(&format!("http://jobs.test/{path}")).unwrap()
                                    .h2c_prior_knowledge().retry(policy).send().await.unwrap();
                                let classified = times.try_recv().unwrap();
                                let arrived = times.try_recv().unwrap();
                                assert!(arrived.duration_since(classified) >= Duration::from_secs(1));
                                assert_eq!(response.remote_addr(), Some(b));
                                assert_eq!((first.connections(), first.requests(), second.requests()), (1, 2, 1));
                            }).unwrap();
                        }
                    }

                    fn check_error_retry(url: &str, timeout: Duration, expected: fn(&AioductError) -> bool) {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            let client = client(&[a, b]);
                            let budget = RetryBudget::new(1, 0);
                            let policy = retry().budget(budget.clone()).classify(move |ctx| {
                                if ctx.attempt() == 0 {
                                    assert!(matches!(ctx.outcome(), RetryOutcome::Error(e) if expected(e)));
                                }
                                RetryDecision::UseDefault
                            });
                            let response = client.get(url).unwrap()
                                .h2c_prior_knowledge().timeout(timeout).retry(policy).send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(b));
                            assert_eq!(budget.available(), 0);
                            assert_eq!((first.requests(), second.requests()), (1, 1));
                        }).unwrap();
                    }

                    #[test]
                    fn error_retry_after_a_stream_reset_prefers_another_peer() {
                        check_error_retry("http://jobs.test/reset", Duration::from_secs(5), |e| !e.is_timeout());
                    }

                    #[test]
                    fn timeout_keeps_the_sender_when_dispatch_is_cancelled() {
                        check_error_retry("http://jobs.test/stall", Duration::from_secs(1), AioductError::is_timeout);
                    }

                    #[test]
                    fn retry_respects_a_forced_address() {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            // Normal selection would send to the IPv4 peer B.
                            let client = builder(&[a, b]).address_family(AddressFamily::PreferIpv4)
                                .build().unwrap();
                            let response = client.get("http://jobs.test/busy").unwrap()
                                .h2c_prior_knowledge().force_addr(a).send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(a));
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!((first.requests(), second.requests()), (2, 0));
                        }).unwrap();
                    }

                    #[test]
                    fn retry_can_use_a_new_generation_of_the_same_address() {
                        let (resolver, a, first, second) = rejoining_peer();
                        $runtime::block_on(async {
                            let trace = Trace::default();
                            let client = $client::builder()
                                .observer(trace.clone())
                                .resolver(resolver)
                                .client_side_load_balancing(policy())
                                .address_family(AddressFamily::PreferIpv6)
                                .timeout(Duration::from_secs(5))
                                .retry(retry()).build().unwrap();
                            let response = client.get("http://jobs.test/busy").unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.remote_addr(), Some(a));
                            assert_eq!((first.connections(), first.requests(), second.requests()), (2, 2, 0));
                            trace.check_retry(a, a, false, Some(StatusCode::SERVICE_UNAVAILABLE), TransportKind::Tcp);
                        }).unwrap();
                    }

                    #[test]
                    fn retry_cannot_replay_a_consumed_upload_or_override_a_veto() {
                        let [(a, first), (b, second)] = h2_pair();
                        $runtime::block_on(async {
                            let client = client(&[a, b]);
                            let response = client.post("http://jobs.test/busy").unwrap()
                                .h2c_prior_knowledge()
                                .body_stream(StreamingBody::new(Full::new(Bytes::from_static(b"once"))))
                                .retry(retry().classify(|_| RetryDecision::Retry)).send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!(response.text().await.unwrap(), "once");
                            let response = client.get("http://jobs.test/busy").unwrap()
                                .h2c_prior_knowledge().retry(retry().classify(|_| RetryDecision::DoNotRetry))
                                .send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!((first.requests(), second.requests()), (2, 0));
                        }).unwrap();
                    }
                }

                $(
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    mod $capability {
                        use aioduct::$mode;
                        use aioduct::runtime::$module::TcpConnector;
                        use aioduct::runtime::$runtime;

                        use super::super::super::quic::check;

                        #[test]
                        fn status_retry_prefers_another_quic_peer() {
                            for warm in [false, true] {
                                check::<$runtime, TcpConnector, $mode>(warm);
                            }
                        }
                    }
                )?
            }
        };
    }

    #[cfg(feature = "tokio")]
    cases!(tokio, TokioRuntime, TokioClient, tokio_rt, SendMode, http3);
    #[cfg(feature = "smol")]
    cases!(smol, SmolRuntime, SmolClient, smol_rt, SendMode, http3);
    #[cfg(feature = "compio")]
    cases!(
        compio,
        CompioRuntime,
        CompioClient,
        compio_rt,
        LocalMode,
        http3
    );
}

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod quic {
    use std::net::UdpSocket;

    use aioduct::tls::RustlsConnector;
    use aioduct::{
        AddressFamily, Certificate, EngineMode, Http3Config, HttpEngine, NoopObserver,
        RuntimeCompletion,
    };
    use aioduct_test_server::h3::h3_server_on_socket;
    use bytes::Bytes;
    use http::{StatusCode, Version};

    use super::{Duration, peers, retry};

    pub(super) fn check<R, C, M>(warm: bool)
    where
        R: RuntimeCompletion,
        C: Default,
        M: EngineMode<R, C, NoopObserver>,
    {
        let (a, cert_a, first) = peers().block_on(h3_server_on_socket(
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            |req, body| {
                if req.uri().path() == "/busy" {
                    (StatusCode::SERVICE_UNAVAILABLE, body)
                } else {
                    (StatusCode::OK, Bytes::from_static(b"sibling"))
                }
            },
        ));
        let (b, cert_b, second) = peers().block_on(h3_server_on_socket(
            UdpSocket::bind("[::1]:0").unwrap(),
            |_, body| (StatusCode::OK, body),
        ));
        R::block_on(async {
            let client = HttpEngine::<R, C, NoopObserver, M>::builder()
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
                .retry(retry())
                .build()
                .unwrap();
            let base = format!("https://localhost:{}", a.port());
            // Discarding a 503 can retire the connection after its last sibling.
            // Keep a live stream so a pooled sender on A remains a real alternative.
            let sibling = if warm {
                Some(
                    client
                        .get(&format!("{base}/warm"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let response = client
                .get(&format!("{base}/busy"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(response.version(), Version::HTTP_3);
            assert_eq!(response.remote_addr(), Some(b));
            response.bytes().await.unwrap();
            if let Some(sibling) = sibling {
                assert_eq!(sibling.remote_addr(), Some(a));
                assert_eq!(sibling.text().await.unwrap(), "sibling");
            }
            assert_eq!(
                (first.requests(), second.requests()),
                (usize::from(warm) + 1, 1)
            );
            assert_eq!((first.connections(), second.connections()), (1, 1));
        })
        .unwrap();
    }
}
