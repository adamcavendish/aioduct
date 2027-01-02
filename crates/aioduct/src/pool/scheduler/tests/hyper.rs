use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use std::io::{Read, Write};
use std::net::SocketAddr;

use super::super::supervisor;
use crate::body::RequestBody;
use crate::pool::{HttpConnection, PooledConnection};
use crate::runtime::RuntimeCompletion;
use crate::runtime::{task_group::TaskGroup, transport::DialTicket};

type ReadyConnection<B> = supervisor::Ready<
    PooledConnection<B>,
    fn(PooledConnection<B>, Completion<PooledConnection<B>>),
>;
pub(super) const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const UPGRADE: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n";

pub(super) fn peer(
    responses: &'static [&'static [u8]],
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for response in responses {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            socket.write_all(response).unwrap();
        }
        let mut byte = [0];
        assert_eq!(
            socket.read(&mut byte).unwrap(),
            0,
            "explicit close reaches peer EOF"
        );
    });
    (address, server)
}

fn dispose_connection<B>(conn: PooledConnection<B>, completion: Completion<PooledConnection<B>>) {
    completion.group.close();
    drop(conn);
}

async fn supervised_h1_handoff<R: RuntimeCompletion, B: http_body::Body + 'static>(
    setup: impl AsyncFn(SocketAddr, Reservation<PooledConnection<B>>) -> ReadyConnection<B>,
    encode_body: fn(RequestBody) -> B,
) {
    for retain_ticket in [false, true] {
        let (address, server) = peer(if retain_ticket { &[] } else { &[OK, OK] });
        let pool = pool(1, 1, 2);
        let key = key(&address.to_string());
        let reservation = reserve(&pool, &key);
        let id = reservation.id;
        let ready = setup(address, reservation).await;
        let retained = if retain_ticket {
            pool.retire(id);
            Some(ready)
        } else {
            let lease = ready.claim().unwrap();
            let group = pool.0.lock().unwrap().physical[&id].group.clone();
            let completion = Completion {
                pool: Arc::downgrade(&pool.0),
                id,
                group,
            };
            exercise_reuse(&pool, &key, lease, encode_body).await;
            completion.tasks_disposed().await;
            None
        };
        let acquired =
            crate::timeout::race_deadline(wait(&pool, &key), R::sleep(Duration::from_secs(5)))
                .await
                .expect("supervised connection was not reclaimed")
                .unwrap();
        let Acquired::Dial(replacement) = acquired else {
            panic!("expected a fresh slot")
        };
        assert_ne!(replacement.id, id);
        server.join().unwrap(); // The peer observed EOF with the ticket still alive.
        if let Some(stale) = retained {
            assert!(matches!(stale.claim(), Err(AcquireRejection::Closed)));
        }
        drop(replacement);
        assert_eq!(charged(&pool), 0);
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn connect_send<R, C>(
    address: SocketAddr,
    ticket: DialTicket,
    group: TaskGroup,
) -> Result<PooledConnection<crate::body::BoxBodySend>, crate::AioductError>
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend + Default,
{
    let client = crate::HttpEngine::<R, C>::new();
    let stream = client
        .inner
        .dial_tcp(
            &http::Uri::from_static("http://localhost/"),
            address,
            None,
            ticket,
        )
        .await?;
    client
        .inner
        .connect_h1_with_observation(stream, None, group)
        .await
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn setup_send<R, C>(
    address: SocketAddr,
    reservation: Reservation<PooledConnection<crate::body::BoxBodySend>>,
) -> ReadyConnection<crate::body::BoxBodySend>
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend + Default,
{
    let (candidate, ticket, observe) = reservation.start_with_ticket().unwrap();
    R::spawn_send(observe);
    let group = candidate.completion().group;
    supervisor::spawn_send::<R, _, _, _, _, _>(
        candidate,
        connect_send::<R, C>(address, ticket, group),
        dispose_connection as fn(_, _),
        // Only the actual I/O owner can certify disposal on a setup error.
        |_| {},
    )
    .await
    .unwrap()
    .unwrap()
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_supervised_h1_handoff_owns_hyper_setup() {
    type R = crate::runtime::TokioRuntime;
    supervised_h1_handoff::<R, _>(
        setup_send::<R, crate::runtime::tokio_rt::TcpConnector>,
        RequestBody::into_box_body,
    )
    .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_supervised_h1_handoff_owns_hyper_setup() {
    type R = crate::runtime::SmolRuntime;
    smol::block_on(supervised_h1_handoff::<R, _>(
        setup_send::<R, crate::runtime::smol_rt::TcpConnector>,
        RequestBody::into_box_body,
    ));
}

#[cfg(feature = "compio")]
async fn connect_local<R, C>(
    address: SocketAddr,
    ticket: DialTicket,
    group: TaskGroup,
) -> Result<PooledConnection<crate::body::BoxBodyLocal>, crate::AioductError>
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone + Default,
{
    let client = crate::HttpEngine::<R, C, crate::NoopObserver, crate::LocalMode>::new();
    let stream = client
        .inner
        .dial_tcp(
            &http::Uri::from_static("http://localhost/"),
            address,
            None,
            ticket,
        )
        .await?;
    client
        .inner
        .connect_h1_with_observation(stream, None, group)
        .await
}

#[cfg(feature = "compio")]
async fn setup_local<R, C>(
    address: SocketAddr,
    reservation: Reservation<PooledConnection<crate::body::BoxBodyLocal>>,
) -> ReadyConnection<crate::body::BoxBodyLocal>
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone + Default,
{
    let (candidate, ticket, observe) = reservation.start_with_ticket().unwrap();
    R::spawn_local(observe);
    let group = candidate.completion().group;
    supervisor::spawn_local::<R, _, _, _, _, _>(
        candidate,
        connect_local::<R, C>(address, ticket, group),
        dispose_connection as fn(_, _),
        |_| {},
    )
    .await
    .unwrap()
    .unwrap()
}

#[cfg(feature = "compio")]
#[test]
fn compio_supervised_h1_handoff_owns_hyper_setup() {
    type R = crate::runtime::CompioRuntime;
    compio_runtime::Runtime::new()
        .unwrap()
        .block_on(supervised_h1_handoff::<R, _>(
            setup_local::<R, crate::runtime::compio_rt::TcpConnector>,
            |body: RequestBody| body.into_local().into_box_body(),
        ));
}

async fn exercise_reuse<B: http_body::Body + 'static>(
    pool: &Scheduler<PooledConnection<B>>,
    key: &PoolKey,
    mut lease: Lease<PooledConnection<B>>,
    encode_body: fn(RequestBody) -> B,
) {
    let id = lease.id;
    for _ in 0..2 {
        let HttpConnection::H1(sender) = &mut lease.value_mut().conn else {
            panic!("expected an H1 connection");
        };
        let response = sender
            .send_request(
                http::Request::get("http://localhost/")
                    .body(encode_body(RequestBody::Buffered(Bytes::new())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        sender.ready().await.unwrap();
        let mut waiting = wait(pool, key);
        assert!(poll(&mut waiting).is_pending());
        lease.checkin(key.clone());
        let Acquired::Reuse(next) = waiting.await.unwrap() else {
            panic!("reuse expected")
        };
        lease = next;
        assert_eq!(lease.id, id);
        assert_eq!(charged(pool), 1);
    }
    lease.checkin(key.clone());
    assert_eq!(charged(pool), 1, "idle is still charged");
    pool.retire(id);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn send_path<R, C>()
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend + Default,
{
    let (address, server) = peer(&[OK, OK]);
    let pool = pool(1, 1, 2);
    let key = key(&address.to_string());
    let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
    R::spawn_send(observe);
    let completion = candidate.completion();
    let conn = connect_send::<R, C>(address, ticket, completion.group.clone())
        .await
        .unwrap();
    let lease = candidate.establish(conn).unwrap();
    exercise_reuse(&pool, &key, lease, RequestBody::into_box_body).await;
    assert!(
        crate::timeout::race_deadline(
            completion.tasks_disposed(),
            R::sleep(Duration::from_secs(5))
        )
        .await
        .is_some()
    );
    drop(
        crate::timeout::race_deadline(wait(&pool, &key), R::sleep(Duration::from_secs(5)))
            .await
            .unwrap()
            .unwrap(),
    );
    assert_eq!(charged(&pool), 0);
    server.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_h1_reuses_one_physical_connection_and_explicitly_closes() {
    send_path::<crate::runtime::TokioRuntime, crate::runtime::tokio_rt::TcpConnector>().await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_h1_reuses_one_physical_connection_and_explicitly_closes() {
    smol::block_on(send_path::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >());
}

#[cfg(feature = "compio")]
#[test]
fn compio_h1_reuses_one_physical_connection_and_explicitly_closes() {
    use crate::runtime::{RuntimeCompletion, RuntimeLocal};
    type R = crate::runtime::CompioRuntime;
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let (address, server) = peer(&[OK, OK]);
        let pool = pool(1, 1, 2);
        let key = key(&address.to_string());
        let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
        R::spawn_local(observe);
        let completion = candidate.completion();
        let conn = connect_local::<R, crate::runtime::compio_rt::TcpConnector>(
            address,
            ticket,
            completion.group.clone(),
        )
        .await
        .unwrap();
        let lease = candidate.establish(conn).unwrap();
        exercise_reuse(&pool, &key, lease, |body: RequestBody| {
            body.into_local().into_box_body()
        })
        .await;
        assert!(
            crate::timeout::race_deadline(
                completion.tasks_disposed(),
                R::sleep(Duration::from_secs(5))
            )
            .await
            .is_some()
        );
        // Driver disposal can precede Compio's asynchronous socket close.
        let mut waiter = wait(&pool, &key);
        assert!(
            crate::timeout::race_deadline(&mut waiter, R::sleep(Duration::from_secs(5)))
                .await
                .unwrap()
                .is_ok()
        );
        drop(waiter);
        assert_eq!(charged(&pool), 0);
        server.join().unwrap();
    });
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn send_upgrade<R, C>()
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend + Default,
{
    let (address, server) = peer(&[UPGRADE]);
    let pool = pool(1, 1, 2);
    let key = key(&address.to_string());
    let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
    R::spawn_send(observe);
    let completion = candidate.completion();
    let stream =
        crate::runtime::transport::connect_send::<R, C>(&C::default(), address, None, ticket)
            .await
            .unwrap();
    let (sender, driver) =
        ::hyper::client::conn::http1::handshake(crate::runtime::hyper_io::HyperIo::new(stream))
            .await
            .unwrap();
    R::spawn_send(
        completion
            .group
            .track(async move {
                driver.with_upgrades().await.unwrap();
            })
            .unwrap(),
    );
    let mut lease = candidate.establish(sender).unwrap();
    let mut response = lease
        .value_mut()
        .send_request(
            http::Request::get("http://localhost/")
                .header("connection", "upgrade")
                .header("upgrade", "test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let upgraded = ::hyper::upgrade::on(&mut response).await.unwrap();
    drop(lease);
    completion.tasks_disposed().await;
    assert_eq!(charged(&pool), 1, "upgraded I/O outlives Hyper's driver");
    let mut waiter = wait(&pool, &key);
    assert!(poll(&mut waiter).is_pending());
    drop(upgraded);
    let Acquired::Dial(reservation) = waiter.await.unwrap() else {
        panic!("released socket capacity")
    };
    assert_ne!(reservation.id, completion.id);
    drop(reservation);
    assert_eq!(charged(&pool), 0);
    server.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_upgrade_keeps_io_charged_after_driver_disposal() {
    send_upgrade::<crate::runtime::TokioRuntime, crate::runtime::tokio_rt::TcpConnector>().await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_upgrade_keeps_io_charged_after_driver_disposal() {
    smol::block_on(send_upgrade::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >());
}

#[cfg(feature = "compio")]
#[test]
fn compio_upgrade_keeps_io_charged_after_driver_disposal() {
    use crate::runtime::RuntimeLocal;
    type R = crate::runtime::CompioRuntime;
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let (address, server) = peer(&[UPGRADE]);
        let pool = pool(1, 1, 2);
        let key = key(&address.to_string());
        let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
        R::spawn_local(observe);
        let completion = candidate.completion();
        let stream = crate::runtime::transport::connect_local::<R, _>(
            &crate::runtime::compio_rt::TcpConnector,
            address,
            None,
            ticket,
        )
        .await
        .unwrap();
        let (sender, driver) =
            ::hyper::client::conn::http1::handshake(crate::runtime::hyper_io::HyperIo::new(stream))
                .await
                .unwrap();
        let (handoff, receiver) = futures_channel::oneshot::channel();
        R::spawn_local(
            completion
                .group
                .track(async move {
                    let parts = driver.without_shutdown().await.unwrap();
                    assert!(handoff.send(parts.io).is_ok());
                })
                .unwrap(),
        );
        let mut lease = candidate.establish(sender).unwrap();
        let response = lease
            .value_mut()
            .send_request(
                http::Request::get("http://localhost/")
                    .header("connection", "upgrade")
                    .header("upgrade", "test")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = receiver.await.unwrap();
        drop(lease);
        completion.tasks_disposed().await;
        assert_eq!(charged(&pool), 1);
        let mut waiter = wait(&pool, &key);
        assert!(poll(&mut waiter).is_pending());
        drop(upgraded);
        assert!(matches!(waiter.await.unwrap(), Acquired::Dial(_)));
        assert_eq!(charged(&pool), 0);
        server.join().unwrap();
    });
}
