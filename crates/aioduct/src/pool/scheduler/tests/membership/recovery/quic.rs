//! The client drives real QUIC on its own runtime. The peers let the test
//! return stream credit between two handshake refusals.

use std::net::UdpSocket;

use aioduct_test_server::h3::{
    Connection as ServerQuicConnection, Endpoint, TransportConfig, server_endpoint,
};
use futures_util::future::join;

use super::*;
use crate::h3_transport::{DialTarget, H3Acquisition, connect_h3_addrs};
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::tls::RustlsConnector;
use crate::{Certificate, Http3Config, HttpEngine};

type Connection = PooledConnection<BoxBodySend>;

struct Pair<R, C> {
    client: HttpEngine<R, C>,
    key: PoolKey,
    a: Member,
    b: Member,
    first: Endpoint,
    backup: Endpoint,
}

impl<R: RuntimePoll, C: ConnectorSend + Default> Pair<R, C> {
    fn new(cap: usize) -> Self {
        let peer = || {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.max_concurrent_bidi_streams(2u32.into());
            let _server = peer_runtime().enter();
            server_endpoint(socket, Arc::new(transport))
        };
        let (first, cert_a) = peer();
        let (backup, cert_b) = peer();
        let a = Member {
            address: first.local_addr().unwrap(),
            ..member(1, 1)
        };
        let b = Member {
            address: backup.local_addr().unwrap(),
            ..member(2, 2)
        };
        let authority: http::uri::Authority =
            format!("localhost:{}", a.address.port()).parse().unwrap();
        let mut key = PoolKey::new(Scheme::HTTPS, authority.clone());
        key.select_h3_endpoint(&authority, None);
        let client = HttpEngine::<R, C>::builder()
            .tls(RustlsConnector::with_extra_roots(&[
                Certificate::from_der(cert_a.to_vec()),
                Certificate::from_der(cert_b.to_vec()),
            ]))
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(10)))
            .http3(true)
            .pool_max_connections_per_key(cap)
            .pool_max_in_flight_requests_per_connection(2)
            .pool_connection_wait_timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        client.inner.core.pool.publish_members(&key.origin, &[a, b]);
        Self {
            client,
            key,
            a,
            b,
            first,
            backup,
        }
    }

    async fn connect(
        &self,
        admission: TcpAdmission<BoxBodySend>,
        addrs: &[SocketAddr],
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let TcpAdmission::Dial(mut dials, mut active) = admission else {
            panic!("expected a reserved dial");
        };
        let mut result = connect_h3_addrs::<R>(
            self.client.inner.h3_endpoint.as_ref().unwrap(),
            &mut dials,
            &mut active,
            DialTarget {
                deadline: crate::client::DispatchDeadline::none(),
                addrs,
                server_name: "localhost",
                is_current: || true,
            },
            /* retain_peer_chain */ false,
            None,
            || {},
        )
        .await?;
        if let Some(H3Acquisition::Fresh(conn)) = &mut result {
            self.client
                .inner
                .core
                .pool
                .attach_active_reservation(conn, &mut active);
        }
        Ok(result)
    }

    async fn open(
        &self,
        selected: Member,
        endpoint: &Endpoint,
    ) -> (Connection, ServerQuicConnection) {
        let pool = &self.client.inner.core.pool;
        let admission = acquire::<R, _>(pool, &self.key, selected).await.unwrap();
        let (result, peer) = join(self.connect(admission, &[selected.address]), async {
            // Accepting an Incoming spawns the server-side Quinn driver.
            let incoming = endpoint.accept().await.unwrap();
            peer_runtime()
                .spawn(async move { incoming.await.unwrap() })
                .await
                .unwrap()
        })
        .await;
        let Some(H3Acquisition::Fresh(mut conn)) = result.unwrap() else {
            panic!("expected a fresh H3 connection");
        };
        R::spawn_send(pool.track_exchanges(&self.key, &mut conn, true));
        let first = publish(pool, &self.key, conn);
        assert_eq!(first.member, Some((&selected).into()));
        (first, peer)
    }

    async fn reuse(&self, selected: Member) -> Connection {
        let TcpAdmission::Reuse(conn) =
            acquire::<R, _>(&self.client.inner.core.pool, &self.key, selected)
                .await
                .unwrap()
        else {
            panic!("expected a reusable stream");
        };
        conn
    }

    async fn failed_generation_skips_returned_credit(&self) {
        let (sender, _peer) = self.open(self.a, &self.first).await;
        let occupied = self.reuse(self.a).await;
        let peers = previous_quic_peer(&sender, self.b);
        let admission = recover::<R, _>(
            &self.client.inner.core.pool,
            &self.key,
            &peers,
            AddressFamily::Any,
        )
        .await;
        assert_eq!(address(&admission), self.a.address);
        let (result, ()) = join(
            self.connect(admission, &[self.a.address, self.b.address]),
            async {
                self.first.accept().await.unwrap().refuse();
                let backup = self.backup.accept().await.unwrap();
                drop(occupied);
                backup.refuse();
            },
        )
        .await;
        let Err(error) = result else {
            panic!("a failed generation cannot be reused in this race");
        };
        assert_eq!(error.remote_addr(), Some(self.b.address));
        // One refusal does not isolate this generation for the next request.
        assert_eq!(self.reuse(self.a).await.physical_id, sender.physical_id);
    }

    async fn warm_backup_precedes_cold_previous_peer(&self) {
        let (sender, _peer) = self.open(self.a, &self.first).await;
        let pool = &self.client.inner.core.pool;
        let previous = member(3, 3);
        pool.publish_members(&self.key.origin, &[previous, self.b, self.a]);
        let balance = Balance {
            family: AddressFamily::Any,
            tried: Default::default(),
            recovery_peers: previous_quic_peer(&sender, previous),
        };
        let (order, warm) = scheduler(pool).lock().dial_order(
            &self.key,
            (&self.b).into(),
            Candidates::All,
            Some(&balance),
            |_| true,
        );
        assert!(warm);
        assert_eq!(
            order,
            [(&self.b).into(), (&self.a).into(), (&previous).into()]
        );
    }

    async fn full_untried_peer_can_still_dial(&self) {
        let (first, _peer_a) = self.open(self.a, &self.first).await;
        let (second, _peer_b) = self.open(self.b, &self.backup).await;
        let occupied = self.reuse(self.b).await;
        assert_eq!(occupied.physical_id, second.physical_id);
        let mut peers = RecoveryPeers::default();
        peers.record(&first);
        let admission = recover::<R, _>(
            &self.client.inner.core.pool,
            &self.key,
            &peers,
            AddressFamily::Any,
        )
        .await;
        assert_eq!(address(&admission), self.b.address);
        assert!(matches!(admission, TcpAdmission::Dial(..)));
    }
}

fn previous_quic_peer(sender: &Connection, member: Member) -> RecoveryPeers {
    let mut rejected = sender.clone_multiplex_sender(None).unwrap();
    rejected.member = Some((&member).into());
    let mut peers = RecoveryPeers::default();
    peers.record(&rejected);
    peers
}

mod contract {
    macro_rules! cases {
        ($name:ident, $runtime:ident, $module:ident, $($case:ident($cap:literal)),+) => {
            mod $name {
                mod http3 {
                    use super::super::super::*;
                    use crate::runtime::{$runtime as R, $module::TcpConnector};

                    $(
                        #[test]
                        fn $case() {
                            R::block_on(async {
                                let pair = Pair::<R, TcpConnector>::new($cap);
                                race_deadline(pair.$case(), R::sleep(Duration::from_secs(5)))
                                    .await.expect("QUIC recovery stalled");
                            }).unwrap();
                        }
                    )+
                }
            }
        };
    }

    macro_rules! recovery {
        ($name:ident, $runtime:ident, $module:ident) => {
            cases!(
                $name,
                $runtime,
                $module,
                failed_generation_skips_returned_credit(3),
                warm_backup_precedes_cold_previous_peer(0),
                full_untried_peer_can_still_dial(0)
            );
        };
    }
    #[cfg(feature = "tokio")]
    recovery!(tokio, TokioRuntime, tokio_rt);
    #[cfg(feature = "smol")]
    recovery!(smol, SmolRuntime, smol_rt);
}
