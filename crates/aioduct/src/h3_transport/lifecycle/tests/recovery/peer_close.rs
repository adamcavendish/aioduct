use super::*;
use crate::h3_transport::quinn_adapter::{Connection, Unsent};
use crate::{HttpProtocolError, PeerOrigin};
use futures_util::stream::FuturesUnordered;
use h3::ConnectionState as _;
use h3::error::StreamError;

pub(super) fn assert_application_close(cause: &HttpProtocolError, code: quinn::VarInt) {
    assert!(
        matches!(
            cause,
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(error_code),
                ..
            } if *error_code == code.into_inner()
        ),
        "{cause:?}"
    );
}

// Drive the pinned h3 client with aioduct's adapter so B can fail before either
// A or the H3 driver observes the same peer close.
pub(super) async fn unsent_before_driver<R: RuntimePoll>(
    runtime: Arc<dyn quinn::Runtime>,
    bidi_credit: u32,
) {
    let endpoint = endpoint(runtime, 16, bidi_credit);
    let (client, peer) = connect_pair(&endpoint).await;
    let adapter = Connection::new(&client, R::now);
    let streams = adapter.request_streams();
    let (mut driver, sender) = h3::client::new(adapter).await.unwrap();
    let mut a = sender.clone();
    let started = http::Request::post("https://localhost/started")
        .header("x-large", "q".repeat(32768))
        .body(())
        .unwrap();
    let mut started = Box::pin(a.send_request(started));
    assert!(futures_util::poll!(&mut started).is_pending());
    let (_send, mut recv) = within::<R, _>(peer.accept_bi()).await.unwrap();
    assert_eq!(recv.id().index(), 0);
    let first = within::<R, _>(recv.read_chunk(1, true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first.bytes[..], &[1]); // HEADERS frame type on A's stream.

    client.set_send_window(0);
    let mut b = sender.clone();
    let mut unsent = Box::pin(
        b.send_request(
            http::Request::post("https://localhost/unsent")
                .body(())
                .unwrap(),
        ),
    );
    assert!(futures_util::poll!(&mut unsent).is_pending());
    // One credit parks B in open_bi. Two park it on the first HEADERS write.
    assert_eq!(streams.active(), bidi_credit as usize);
    let mut driver_task = FuturesUnordered::new();
    driver_task.push(driver.wait_idle());
    assert!(futures_util::poll!(driver_task.next()).is_pending());

    let code = quinn::VarInt::from_u32(0x102); // H3_INTERNAL_ERROR
    peer.close(code, b"close before B's first byte");
    assert!(matches!(within::<R, _>(client.closed()).await,
        quinn::ConnectionError::ApplicationClosed(close) if close.error_code == code
    ));
    let b_result = within::<R, _>(unsent).await;
    assert!(
        sender.get_conn_error().is_none(),
        "B populated h3's shared error"
    );
    let Err(StreamError::Undefined(source)) = b_result else {
        panic!("B must receive the adapter's zero-write evidence");
    };
    let Unsent(cause) = *source.downcast::<Unsent>().unwrap();
    assert_application_close(&cause, code);

    // Only a wake can make the parked driver runnable. A has not recorded
    // its ordinary connection error, so the driver must observe QUIC closure.
    let cause = crate::h3_transport::error::from_h3_connection_error(
        within::<R, _>(driver_task.next()).await.unwrap(),
    );
    assert_application_close(&cause, code);
    let Err(StreamError::ConnectionError(cause)) = within::<R, _>(started).await else {
        panic!("A must receive an ordinary connection error after writing HEADERS");
    };
    assert_application_close(
        &crate::h3_transport::error::from_h3_connection_error(cause),
        code,
    );
    assert!(peer.accept_bi().await.is_err());
    assert_eq!(streams.active(), 0);
}
