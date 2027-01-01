//! Exercise managed HTTP/3 admission and withdrawal below request dispatch.

mod race;

use std::cell::Cell;
use std::future::{Future, pending};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};

use aioduct_test_server::h3::H3RequestStream;
use bytes::{Buf, Bytes};
use futures_util::future::join;
use http_body_util::StreamBody;

use super::balance::{balanced_ticket, deadlines, next, poll_across_cutoff, reused, scheduler};
use super::*;
use crate::body::RequestBody;
use crate::client::{AttemptTimeouts, DispatchDeadline};
use crate::core::time::MonoTime;
use crate::h3_transport::test_peer::{endpoint, endpoint_on};
use crate::h3_transport::{self, DialTarget, Endpoints, H3Acquisition};
use crate::pool::scheduler::{AcquireRejection, SpareDemand};
use crate::pool::{ActiveStreamPermit, HttpConnection, ProxyRoute};
use crate::runtime::test_runtime::DevTcpConnector;
use crate::runtime::time::MonoClock;
use crate::{Http3Config, HttpEngine, PoolLimitKind, ProxyConfig, Response, SseEvent};

type TestClient = HttpEngine<DevPollRuntime, DevTcpConnector>;

fn fresh(result: H3Acquisition) -> Connection {
    match result {
        H3Acquisition::Fresh(conn) => conn,
        H3Acquisition::FreshZeroRtt(fresh) => fresh.pooled,
        H3Acquisition::Reuse(_) => panic!("unexpected warm sender"),
    }
}

fn h3_key(authority: &str) -> PoolKey {
    let authority: http::uri::Authority = authority.parse().unwrap();
    let mut key = PoolKey::new(Scheme::HTTPS, authority.clone());
    key.select_h3_endpoint(&authority, None);
    key
}

#[tokio::test]
async fn tokio_only_direct_h3_shares_origin_members_but_not_tcp_capacity() {
    let pool = pool(1, 1, 1);
    let a = member(1, 1);
    let tcp = key();
    let quic = h3_key("SERVICE.test:443");
    pool.publish_members(&tcp.origin, &[a]);
    let tcp_dial = acquire::<DevPollRuntime, _>(&pool, &tcp, a).await.unwrap();
    let quic_dial = acquire::<DevPollRuntime, _>(&pool, &quic, a).await.unwrap();
    assert_eq!(address(&tcp_dial), address(&quic_dial));
    assert_eq!(pool.snapshot().connections, 2);

    let mut other_host = quic.clone();
    other_host.h3_endpoint = Some(("alt.test".into(), 443));
    let mut other_port = quic.clone();
    other_port.h3_endpoint = Some(("service.test".into(), 8443));
    let mut forced = quic.clone();
    forced.forced_addr = Some(a.address);
    let mut proxied = quic.clone();
    let proxy = ProxyConfig::http("http://proxy.test").unwrap();
    proxied.proxy_route = ProxyRoute::proxied(proxy.route_identity());
    for key in [other_host, other_port, forced, proxied] {
        assert!(matches!(
            balanced::<DevPollRuntime, _>(&pool, &key, AddressFamily::Any, /* reuse */ true).await,
            Err(AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::ConfirmedEmpty
            })
        ));
    }
    pool.publish_members(&tcp.origin, &[]);
    assert_eq!(pool.snapshot().connections, 0);
    for offer in [tcp_dial, quic_dial] {
        let TcpAdmission::Dial(dials, _) = offer else {
            panic!("expected a dial")
        };
        assert!(dials.start::<DevPollRuntime>().await.is_err());
    }
}

struct Service {
    client: TestClient,
    key: PoolKey,
    a: Member,
    peer: h3_transport::test_peer::TestPeer,
}

type Peer = aioduct_test_server::h3::ServerConnection;

impl Service {
    fn new(cap: usize, streams: usize, credit: u32) -> Self {
        let peer = endpoint::<DevPollRuntime>(16, credit);
        Self::with_peer(cap, streams, peer)
    }

    fn with_peer(cap: usize, streams: usize, peer: h3_transport::test_peer::TestPeer) -> Self {
        let address = peer.local_addr().unwrap();
        let key = h3_key(&format!("localhost:{}", address.port()));
        let client = TestClient::builder()
            .tls(RustlsConnector::danger_accept_invalid_certs())
            // Keep Quinn's real drain timer short for stalled loopback handshakes.
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(10)))
            .http3(crate::Http3Mode::Strict)
            .pool_max_connections_per_key(cap)
            .pool_max_in_flight_requests_per_connection(streams)
            .pool_connection_wait_timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let a = Member {
            address,
            ..member(1, 1)
        };
        client.inner.core.pool.publish_members(&key.origin, &[a]);
        Self {
            client,
            key,
            a,
            peer,
        }
    }

    fn pool(&self) -> &Pool {
        &self.client.inner.core.pool
    }

    async fn connect(
        &self,
        on_quic_complete: impl FnOnce() + Send,
    ) -> (
        Option<Connection>,
        Option<aioduct_test_server::h3::Connection>,
    ) {
        let TcpAdmission::Dial(mut dials, mut active) = next(self.pool(), &self.key).await else {
            panic!("expected a fresh H3 dial");
        };
        let endpoints = self.client.inner.h3_endpoint.as_ref().unwrap();
        assert_eq!(
            matches!(endpoints, Endpoints::Exclusive(_)),
            self.pool().has_physical_limit()
        );
        let (client, peer) = join(
            h3_transport::connect_h3_addrs::<DevPollRuntime>(
                endpoints,
                &mut dials,
                &mut active,
                DialTarget {
                    deadline: DispatchDeadline::none(),
                    addrs: &[self.a.address],
                    server_name: "localhost",
                    is_current: || true,
                    zero_rtt_key: None,
                    allow_zero_rtt: false,
                },
                /* retain_peer_chain */ false,
                None,
                on_quic_complete,
            ),
            async { self.peer.accept().await.unwrap().await },
        )
        .await;
        let mut conn = client.unwrap().map(fresh);
        let peer = if let Some(conn) = &mut conn {
            self.pool().attach_active_reservation(conn, &mut active);
            Some(peer.unwrap())
        } else {
            assert_accepted_or_abandoned(peer)
        };
        (conn, peer)
    }

    async fn open(&self) -> (Connection, aioduct_test_server::h3::Connection) {
        let (conn, peer) = self.connect(|| {}).await;
        let first = publish_sender(self.pool(), &self.key, conn.unwrap());
        assert_eq!(first.member, Some((&self.a).into()));
        assert_eq!(first.remote_addr, Some(self.a.address));
        assert!(self.pool().checkout_h3(&self.key).is_none());
        (first, peer.unwrap())
    }
}

fn assert_accepted_or_abandoned(
    result: Result<
        aioduct_test_server::h3::Connection,
        aioduct_test_server::h3::quic::ConnectionError,
    >,
) -> Option<aioduct_test_server::h3::Connection> {
    match result {
        Ok(conn) => Some(conn),
        // When `on_quic_complete` invalidates the dial, the client sends
        // `APPLICATION_CLOSE("H3 setup abandoned")` immediately after `Finished`,
        // so the server handshake can legitimately observe that close directly.
        Err(aioduct_test_server::h3::quic::ConnectionError::ApplicationClosed(close))
            if close.reason.as_ref() == b"H3 setup abandoned" =>
        {
            None
        }
        Err(err) => panic!("unexpected peer accept error: {err:?}"),
    }
}

async fn accept(peer: &mut Peer, path: &str) -> H3RequestStream {
    let request = peer.accept().await.unwrap().unwrap();
    let (head, stream) = request.resolve_request().await.unwrap();
    assert_eq!(head.uri().path(), path);
    stream
}

async fn send(mut conn: Connection, path: &str, body: RequestBody) -> Response {
    let uri: http::Uri = format!("https://localhost/{path}").parse().unwrap();
    let request = http::Request::post(&uri)
        .body(body.into_box_body())
        .unwrap();
    let Some(ActiveStreamPermit::H3(lease)) = conn.take_active_stream_permit() else {
        panic!("expected a reserved exchange");
    };
    let HttpConnection::H3(sender) = &mut conn.conn else {
        panic!("expected H3")
    };
    h3_transport::send_request::<DevPollRuntime, _>(sender, request, uri, None, Some(lease), || {})
        .await
        .unwrap()
}

async fn until(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

// Control only the acquisition clock. Tokio continues driving real QUIC I/O.
fn dial_deadline() -> (DispatchDeadline, impl FnOnce()) {
    thread_local! {
        static CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }
    let limit = Duration::from_secs(1);
    let clock = MonoClock::from_mono_fn(|| CLOCK.with(Cell::get));
    let timeouts = AttemptTimeouts::with_clock(clock, Some(limit), None);
    let deadline = timeouts.start_connection().acquisition_deadline();
    (deadline, move || {
        CLOCK.with(|now| now.set(now.get().plus(limit)));
    })
}

#[tokio::test]
async fn tokio_managed_h3_expired_setup_cannot_claim_the_first_exchange() {
    let service = Service::new(1, 1, 1);
    let pool = service.pool();
    let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
        panic!("expected a fresh H3 dial");
    };
    // Exercise the pre-publication check without the outer timer. Even a
    // successful last poll of the control stream must honor the deadline.
    let (deadline, expire) = dial_deadline();
    let (result, peer) = join(
        h3_transport::connect_h3_addrs::<DevPollRuntime>(
            service.client.inner.h3_endpoint.as_ref().unwrap(),
            &mut dials,
            &mut active,
            DialTarget {
                deadline,
                addrs: &[service.a.address],
                server_name: "localhost",
                is_current: || true,
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            /* retain_peer_chain */ false,
            None,
            expire,
        ),
        async { service.peer.accept().await.unwrap().await },
    )
    .await;
    assert_accepted_or_abandoned(peer);
    let Err(error) = result else {
        panic!("expired setup must fail")
    };
    assert_eq!(error.remote_addr(), Some(service.a.address));
    assert!(matches!(error.inner(), Some(AioductError::ConnectTimeout)));
    drop(active);
    until(|| pool.snapshot().connections == 0).await;
}

#[tokio::test]
async fn tokio_h3_withdrawal_during_route_check_reselects_before_quic() {
    for cap in [0, 1] {
        let service = Service::new(cap, 1, 1);
        let pool = service.pool();
        let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
            panic!("expected a fresh H3 dial");
        };
        let result = h3_transport::connect_h3_addrs::<DevPollRuntime>(
            service.client.inner.h3_endpoint.as_ref().unwrap(),
            &mut dials,
            &mut active,
            DialTarget {
                deadline: DispatchDeadline::none(),
                addrs: &[service.a.address],
                server_name: "localhost",
                is_current: || {
                    pool.publish_members(&service.key.origin, &[]);
                    true
                },
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            /* retain_peer_chain */ false,
            None,
            || panic!("withdrawal must precede the handshake"),
        )
        .await
        .unwrap();
        assert!(result.is_none());
        until(|| pool.snapshot().connections == 0).await;
    }
}

#[tokio::test]
async fn tokio_h3_dial_cannot_spend_a_reservation_on_another_address() {
    let service = Service::new(1, 1, 1);
    let pool = service.pool();
    let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
        panic!("expected a fresh H3 dial");
    };
    let other = SocketAddr::from(([127, 0, 0, 2], service.a.address.port()));
    let result = h3_transport::connect_h3_addrs::<DevPollRuntime>(
        service.client.inner.h3_endpoint.as_ref().unwrap(),
        &mut dials,
        &mut active,
        DialTarget {
            deadline: DispatchDeadline::none(),
            addrs: &[other],
            server_name: "localhost",
            is_current: || panic!("the route has no authorized address to dial"),
            zero_rtt_key: None,
            allow_zero_rtt: false,
        },
        /* retain_peer_chain */ false,
        None,
        || panic!("unexpected QUIC connection"),
    )
    .await
    .unwrap();
    assert!(result.is_none());
    assert_eq!(pool.snapshot().connections, 0);
}

#[tokio::test]
async fn tokio_h3_reservation_ignores_ipv6_flowinfo_but_requires_the_same_scope_and_port() {
    let pool = pool(1, 1, 1);
    let key = h3_key("service.test:443");
    let tls = RustlsConnector::with_webpki_roots();
    let endpoints =
        Endpoints::new::<DevPollRuntime>(tls.config().clone(), None, /* finite */ true).unwrap();
    let ip = "fe80::1".parse().unwrap();
    let reserved = Member {
        address: SocketAddrV6::new(ip, 443, 0, 7).into(),
        ..member(1, 1)
    };
    pool.publish_members(&key.origin, &[reserved]);
    for (peer, matches) in [
        (SocketAddrV6::new(ip, 443, 12, 7), true),
        (SocketAddrV6::new(ip, 443, 0, 8), false),
        (SocketAddrV6::new(ip, 8443, 0, 7), false),
    ] {
        let TcpAdmission::Dial(mut dials, mut active) = next(&pool, &key).await else {
            panic!("expected a fresh H3 dial");
        };
        // Only an authorized address reaches route validation. Stop there so
        // the test needs neither a link-local interface nor an IPv6 socket.
        let checked = AtomicBool::new(false);
        let result = h3_transport::connect_h3_addrs::<DevPollRuntime>(
            &endpoints,
            &mut dials,
            &mut active,
            DialTarget {
                deadline: DispatchDeadline::none(),
                addrs: &[peer.into()],
                server_name: "service.test",
                is_current: || {
                    checked.store(true, Ordering::Relaxed);
                    false
                },
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            /* retain_peer_chain */ false,
            None,
            || panic!("unexpected QUIC connection"),
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert_eq!(checked.load(Ordering::Relaxed), matches, "{peer:?}");
        assert_eq!(pool.snapshot().connections, 0);
    }
}

#[tokio::test]
async fn tokio_managed_h3_generation_change_after_quic_releases_the_slot_before_rerouting() {
    let service = Service::new(1, 2, 1);
    let pool = service.pool();
    let replacement = Member {
        generation: 2,
        ..service.a
    };
    let (first, _peer) = service
        .connect(|| {
            pool.publish_members(&service.key.origin, &[replacement]);
        })
        .await;
    assert!(first.is_none());
    assert_eq!(pool.snapshot().connections, 0);
    let next = next(pool, &service.key).await;
    assert_eq!(address(&next), replacement.address);
}

#[tokio::test]
async fn tokio_h3_expiry_between_quic_and_first_claim_rejects_the_connection() {
    let service = Service::new(1, 2, 1);
    let pool = service.pool();
    let (first, _peer) = service
        .connect(|| {
            pool.member_publisher(&service.key.origin)
                .publish([(&service.a, Some(pool.now()))].into_iter())
                .run();
        })
        .await;
    assert!(first.is_none());
    until(|| pool.snapshot().connections == 0).await;
    assert!(matches!(
        balanced::<DevPollRuntime, _>(
            pool,
            &service.key,
            AddressFamily::Any,
            /* reuse */ true
        )
        .await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::MaxStaleExceeded
        })
    ));
}

#[tokio::test]
async fn tokio_h3_replacement_between_claim_and_publication_cannot_revive_the_old_sender() {
    let service = Service::new(0, 2, 1);
    let pool = service.pool();
    let key = &service.key;
    let (old, _peer) = service.connect(|| {}).await;
    let new = Member {
        generation: 2,
        ..service.a
    };
    pool.publish_members(&key.origin, &[new]);
    let first = publish_sender(pool, key, old.unwrap());
    let group = first.task_group.as_ref().unwrap().clone();
    assert!(!group.is_closing());
    assert_eq!(pool.snapshot().draining_connections, 1);
    assert_eq!(pool.snapshot().reusable_connections, 0);
    let (replacement, _peer) = service.connect(|| {}).await;
    let second = publish_sender(pool, key, replacement.unwrap());
    assert_ne!(first.physical_id, second.physical_id);
    assert_eq!(second.member, Some((&new).into()));
    drop(first);
    assert!(group.is_closing());
    assert_eq!(reused(pool, key).await.physical_id, second.physical_id);
}

#[tokio::test]
async fn tokio_h3_cutoff_rechecks_fast_and_queued_streams_and_refunds_credit() {
    let service = Service::new(1, 1, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, _peer) = service.open().await;
    let budget = first.exchange_budget.clone().unwrap();
    let physical = scheduler(pool);
    let start = pool.now();
    let cutoff = start.plus(Duration::from_secs(60));
    pool.member_publisher(&key.origin)
        .publish([(&service.a, Some(cutoff))].into_iter())
        .run();
    let mut queued = balanced_ticket(&physical, key, None);
    assert!(poll(&mut queued).is_pending());
    drop(first);
    for mut request in [queued, balanced_ticket(&physical, key, None)] {
        assert!(matches!(
            poll_across_cutoff(&mut request, start, cutoff),
            Poll::Ready(Err(AcquireRejection::Stale))
        ));
        assert_eq!(budget.inventory(), (0, true, true));
    }
    pool.publish_members(&key.origin, &[service.a]);
    let first = reused(pool, key).await;
    let mut older = balanced_ticket(&physical, key, None);
    let mut younger = balanced_ticket(&physical, key, None);
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    drop(first);
    assert!(poll(&mut younger).is_pending());
    assert_eq!(budget.inventory().0, 1);
    drop(older);
    // No watcher poll: the refund must precede reassignment under the same lock.
    let state = physical.lock();
    assert!(matches!(
        state.waiters.values().next().unwrap().assignment,
        Some(Assignment::Stream(..))
    ));
}

#[tokio::test]
async fn tokio_h3_withdrawal_preserves_claims_waiting_for_credit_and_sse_until_disposal() {
    tokio::time::timeout(Duration::from_secs(10), drain_with_fifo())
        .await
        .unwrap();
}

async fn drain_with_fifo() {
    let service = Service::new(1, 3, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, peer) = service.open().await;
    let group = first.task_group.as_ref().unwrap().clone();
    let disposal = group.track(pending()).unwrap();
    let mut h3 = Peer::new(peer.clone()).await.unwrap();
    let (response, mut sse) = join(
        send(first, "events", RequestBody::Buffered(Bytes::new())),
        async {
            let mut stream = accept(&mut h3, "/events").await;
            assert!(stream.recv_data().await.unwrap().is_none());
            stream
                .send_response(
                    http::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"data: first\n\n"))
                .await
                .unwrap();
            stream
        },
    )
    .await;
    let mut events = response.into_sse_stream();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "first"));
    let mut claimed = pin!(send(
        reused(pool, key).await,
        "claimed",
        RequestBody::Buffered(Bytes::new()),
    ));
    assert!(poll(&mut claimed).is_pending());
    let spare = reused(pool, key).await;
    let physical = scheduler(pool);
    let mut older = pin!(next(pool, key));
    let mut younger = pin!(next(pool, key));
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    let tickets = deadlines(&physical);
    assert_eq!(tickets.len(), 2);
    drop(spare);
    until(|| {
        matches!(
            physical.lock().waiters.values().next().unwrap().assignment,
            Some(Assignment::Stream(..))
        )
    })
    .await;
    let new = Member {
        generation: 2,
        ..service.a
    };
    let publication = pool
        .member_publisher(&key.origin)
        .publish([(&new, None)].into_iter());
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    publication.run();
    assert!(poll(&mut younger).is_pending() && poll(&mut older).is_pending());
    assert_eq!(deadlines(&physical), tickets);
    assert_eq!(pool.snapshot().draining_connections, 1);
    peer.set_max_concurrent_bi_streams(2u32.into());
    let (response, ()) = join(claimed, async {
        let mut stream = accept(&mut h3, "/claimed").await;
        assert!(stream.recv_data().await.unwrap().is_none());
        stream.send_response(http::Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    assert!(response.bytes().await.unwrap().is_empty());
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    sse.send_data(Bytes::from_static(b"data: last\n\n"))
        .await
        .unwrap();
    sse.finish().await.unwrap();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "last"));
    assert!(events.next().await.is_none());
    peer.closed().await;
    assert_eq!(pool.snapshot().connections, 1);
    assert!(poll(&mut older).is_pending());
    disposal.await;
    until(|| {
        physical
            .lock()
            .waiters
            .values()
            .next()
            .unwrap()
            .assignment
            .is_some()
    })
    .await;
    assert!(poll(&mut younger).is_pending());
    assert_eq!(deadlines(&physical), tickets);
    let TcpAdmission::Dial(dials, _) = older.await else {
        panic!("expected replacement dial")
    };
    assert_eq!(dials.member_address(), Some(new.address));
    assert_eq!(
        physical.lock().physical.values().next().unwrap().member,
        Some((&new).into())
    );
    drop(dials);
    assert!(matches!(younger.await, TcpAdmission::Dial(..)));
}

#[tokio::test]
async fn tokio_h3_withdrawal_allows_upload_after_an_early_response() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let service = Service::new(0, 2, 1);
        let pool = service.pool();
        let (first, peer) = service.open().await;
        let mut h3 = Peer::new(peer.clone()).await.unwrap();
        let (release, wait) = futures_channel::oneshot::channel();
        let body = crate::body::StreamingBody::new(StreamBody::new(futures_util::stream::once(
            async move {
                wait.await.unwrap();
                Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(
                    b"upload",
                )))
            },
        )));
        let (response, mut stream) =
            join(send(first, "upload", RequestBody::Streaming(body)), async {
                let mut stream = accept(&mut h3, "/upload").await;
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
                stream
            })
            .await;
        assert!(response.bytes().await.unwrap().is_empty());
        pool.publish_members(&service.key.origin, &[]);
        assert_eq!(pool.snapshot().draining_connections, 1);
        release.send(()).unwrap();
        let mut data = stream.recv_data().await.unwrap().unwrap();
        assert_eq!(data.copy_to_bytes(data.remaining()), "upload");
        assert!(stream.recv_data().await.unwrap().is_none());
        peer.closed().await;
        until(|| pool.snapshot().connections == 0).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tokio_h3_parked_handshake_wakes_on_removal_or_shortened_cutoff() {
    for cap in [0, 1] {
        let service = Service::new(cap, 1, 1);
        let pool = service.pool();
        let key = &service.key;
        let TcpAdmission::Dial(mut dials, mut active) = next(pool, key).await else {
            panic!("expected fresh H3");
        };
        // A mapped AAAA answer authorizes the same physical IPv4 peer.
        let addresses = [SocketAddr::from((
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            service.a.address.port(),
        ))];
        let dial = h3_transport::connect_h3_addrs::<DevPollRuntime>(
            service.client.inner.h3_endpoint.as_ref().unwrap(),
            &mut dials,
            &mut active,
            DialTarget {
                deadline: DispatchDeadline::none(),
                addrs: &addresses,
                server_name: "localhost",
                is_current: || true,
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            /* retain_peer_chain */ false,
            None,
            || panic!("the peer never accepted QUIC"),
        );
        let mut dial = pin!(dial);
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        assert!(
            dial.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let waiting = service.peer.accept().await.unwrap();
        let before = wakes.0.load(Ordering::SeqCst);
        if cap == 0 {
            pool.publish_members(&key.origin, &[]);
        } else {
            pool.member_publisher(&key.origin)
                .publish([(&service.a, Some(pool.now()))].into_iter())
                .run();
        }
        assert!(wakes.0.load(Ordering::SeqCst) > before);
        assert!(matches!(poll(&mut dial), Poll::Ready(Ok(None))));
        drop(waiting);
        until(|| pool.snapshot().connections == 0).await;
    }
}

fn peer_sockets() -> io::Result<(UdpSocket, UdpSocket)> {
    // Prefer two peers on the same shared socket. Darwin normally has
    // only one IPv4 loopback address, so also support a dual-stack pair.
    for attempt in 0..8 {
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = first.local_addr()?.port();
        let second = match UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), port)) {
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                UdpSocket::bind((Ipv6Addr::LOCALHOST, port))
            }
            result => result,
        };
        match second {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && attempt < 7 => continue,
            result => return Ok((first, result?)),
        }
    }
    unreachable!()
}

#[tokio::test]
async fn tokio_h3_two_live_members_drain_independently() {
    let (a, b) = peer_sockets().unwrap();
    let peer_on = |socket| endpoint_on::<DevPollRuntime>(socket, 16, 2, None);
    let service = Service::with_peer(0, 2, peer_on(a));
    let pool = service.pool();
    let key = &service.key;
    let (first, peer) = service.open().await;
    let other = Service {
        client: service.client.clone(),
        key: key.clone(),
        a: Member {
            address: b.local_addr().unwrap(),
            ..member(2, 2)
        },
        peer: peer_on(b),
    };
    pool.publish_members(&key.origin, &[service.a, other.a]);
    let (second, other_peer) = other.open().await;
    assert_ne!(first.physical_id, second.physical_id);
    assert_eq!(
        reuse(pool, key, other.a).await.physical_id,
        second.physical_id
    );
    pool.publish_members(&key.origin, &[service.a]);
    drop(second);
    other_peer.closed().await;
    until(|| pool.snapshot().connections == 1).await;
    let live = reused(pool, key).await;
    assert_eq!(live.physical_id, first.physical_id);
    let mut server = Peer::new(peer).await.unwrap();
    let (response, ()) = join(
        send(live, "live", RequestBody::Buffered(Bytes::new())),
        async {
            let mut stream = accept(&mut server, "/live").await;
            assert!(stream.recv_data().await.unwrap().is_none());
            stream.send_response(http::Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        },
    )
    .await;
    assert!(response.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn tokio_h3_balanced_fifo_has_priority_across_member_credit_returns() {
    let service = Service::new(1, 1, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, _peer) = service.open().await;
    let other = Member {
        address: ([127, 0, 0, 2], service.a.address.port()).into(),
        ..member(2, 2)
    };
    pool.publish_members(&key.origin, &[service.a, other]);
    let physical = scheduler(pool);
    let mut oldest = balanced_ticket(&physical, key, None);
    assert!(poll(&mut oldest).is_pending());
    assert_eq!(oldest.member, Some((&other).into()));
    let id = first.physical_id;
    drop(first);
    // Credit returned after the FIFO pass but before a younger fast claim.
    assert!(physical.lock().awaits_reuse(key, Some((&service.a).into())));
    assert!(!physical.lock().awaits_reuse(key, None));
    let Acquired::Stream(conn, _) = take(&mut oldest) else {
        panic!("the oldest waiter should get the returned stream");
    };
    assert_eq!(conn.physical_id, id);
}

#[tokio::test]
async fn tokio_h3_returned_credit_beats_idle_eviction_before_the_watcher_runs() {
    let service = Service::new(1, 1, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, _peer) = service.open().await;
    let id = first.physical_id;
    let physical = scheduler(pool);
    let mut ticket = balanced_ticket(&physical, key, None);
    assert!(poll(&mut ticket).is_pending());
    drop(first);
    // A different executor can return credit between scheduler locks.
    let spare = Pool::take_spare(&mut pool.inner.lock().unwrap(), key, SpareDemand::Queued);
    assert!(spare.is_none(), "the queued ticket can now use this sender");
    let Acquired::Stream(conn, _) = take(&mut ticket) else {
        panic!("expected handoff without redial");
    };
    assert_eq!(conn.physical_id, id);
}

#[tokio::test]
async fn tokio_h3_no_wait_reclaims_a_stale_idle_sender_without_queueing() {
    for expected in [
        PoolLimitKind::MaxConnectionsPerKey,
        PoolLimitKind::MaxWaiters,
    ] {
        let service = Service::new(1, 1, 1);
        let mut pool = service.pool().clone();
        if expected == PoolLimitKind::MaxWaiters {
            scheduler(&pool).lock().limits.waiters = 0;
        } else {
            pool.wait_timeout = None;
        }
        let key = &service.key;
        let (first, _peer) = service.open().await;
        let other = Member {
            address: ([127, 0, 0, 2], service.a.address.port()).into(),
            ..member(2, 2)
        };
        drop(first);
        pool.member_publisher(&key.origin)
            .publish([(&service.a, Some(pool.now())), (&other, None)].into_iter())
            .run();
        let mut request = pin!(balanced::<DevPollRuntime, _>(
            &pool,
            key,
            AddressFamily::Any,
            /* reuse */ true
        ));
        assert!(matches!(
            poll(&mut request),
            Poll::Ready(Err(AioductError::PoolLimit {
                kind,
                ..
            })) if kind == expected
        ));
        assert_eq!(pool.snapshot().draining_connections, 1);
        until(|| pool.snapshot().connections == 0).await;
        assert_eq!(address(&next(&pool, key).await), other.address);
    }
}

#[tokio::test]
async fn tokio_h3_expired_idle_member_makes_room_for_a_live_member_at_cap_one() {
    let service = Service::new(1, 2, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, _peer) = service.open().await;
    let other = Member {
        address: ([127, 0, 0, 2], service.a.address.port()).into(),
        ..member(2, 2)
    };
    pool.publish_members(&key.origin, &[service.a, other]);
    // Even with greater load, the only reusable member beats a blocked dial.
    assert_eq!(reused(pool, key).await.physical_id, first.physical_id);
    drop(first);
    pool.member_publisher(&key.origin)
        .publish([(&service.a, Some(pool.now())), (&other, None)].into_iter())
        .run();
    let admission = next(pool, key).await;
    assert_eq!(address(&admission), other.address);
    assert_eq!(pool.snapshot().connections, 1);
}

#[tokio::test]
async fn tokio_h3_full_sender_allows_an_independent_dial_which_yields_to_returned_credit() {
    let service = Service::new(2, 1, 1);
    let pool = service.pool();
    let key = &service.key;
    let (first, _peer) = service.open().await;
    let id = first.physical_id;
    let second = next(pool, key).await;
    assert!(matches!(second, TcpAdmission::Dial(..)));
    let mut queued = pin!(next(pool, key));
    assert!(poll(&mut queued).is_pending());
    drop(second);
    {
        let physical = scheduler(pool);
        let state = physical.lock();
        assert!(matches!(
            state.waiters.values().next().unwrap().assignment,
            Some(Assignment::Dial(_))
        ));
    }
    drop(first);
    let TcpAdmission::Reuse(conn) = queued.await else {
        panic!("the offered dial must yield to the existing sender");
    };
    assert_eq!(conn.physical_id, id);
    assert_eq!(pool.snapshot().connections, 1);
}
