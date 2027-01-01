#[cfg(any(feature = "tokio", feature = "smol"))]
use std::future::poll_fn;

#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::h3_proto::headers::encode_request_headers;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::h3_transport::connection::{H3ClientDriver, OpenRejection};
use crate::{HttpProtocolError, PeerOrigin};

#[cfg(any(feature = "tokio", feature = "smol"))]
use super::*;

pub(super) fn assert_application_close(cause: &HttpProtocolError, code: quinn_proto::VarInt) {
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

// Drive our native H3ClientDriver directly so B can fail before either A or
// the driver observes the same peer close.
#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) async fn unsent_before_driver<R: RuntimePoll>(bidi_credit: u32) {
    let endpoint = endpoint::<R>(16, bidi_credit);
    let (client, peer) = connect_pair(&endpoint).await;
    let (mut driver, sender) = H3ClientDriver::new(
        &client,
        crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
        crate::clock::MonoClock::for_runtime::<R>(),
    )
    .await
    .unwrap();
    let streams = sender.active_streams_counter();

    let mut started_headers = http::HeaderMap::new();
    started_headers.insert(
        "x-large",
        http::HeaderValue::from_str(&"q".repeat(32768)).unwrap(),
    );
    let started_wire = encode_request_headers(
        &http::Method::POST,
        &"https://localhost/started".parse().unwrap(),
        &started_headers,
        None,
        None,
        None,
    )
    .unwrap();
    let a = sender.clone();
    let mut started = Box::pin(async move {
        a.open_request(started_wire, http::Method::POST, None, None, None)
            .await
    });
    assert!(futures_util::poll!(&mut started).is_pending());
    let (_send, mut recv) = within::<R, _>(peer.accept_bi()).await.unwrap();
    assert_eq!(recv.id().index(), 0);
    let first = within::<R, _>(recv.read_chunk(1, true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first.bytes[..], &[1]); // HEADERS frame type on A's stream.

    client.set_send_window(0);
    let unsent_wire = encode_request_headers(
        &http::Method::POST,
        &"https://localhost/unsent".parse().unwrap(),
        &http::HeaderMap::new(),
        None,
        None,
        None,
    )
    .unwrap();
    let b = sender.clone();
    let mut unsent = Box::pin(async move {
        b.open_request(unsent_wire, http::Method::POST, None, None, None)
            .await
    });
    assert!(futures_util::poll!(&mut unsent).is_pending());
    // One credit parks B in open_bi. Two park it on the first HEADERS write.
    assert_eq!(streams.load(Ordering::SeqCst), bidi_credit as usize);
    let mut driver_fut = Box::pin(poll_fn(|cx| driver.poll_drive(cx)));
    assert!(futures_util::poll!(&mut driver_fut).is_pending());

    let code = quinn_proto::VarInt::from_u32(0x102); // H3_INTERNAL_ERROR
    peer.close(code, b"close before B's first byte");
    assert!(matches!(within::<R, _>(client.closed()).await,
        ServerConnectionError::ApplicationClosed(close) if close.error_code == code
    ));
    let b_result = within::<R, _>(unsent).await;
    let Err(OpenRejection::Unsent(cause)) = b_result else {
        panic!("B must receive zero-write OpenRejection::Unsent evidence");
    };
    assert_application_close(&cause, code);

    // Only a wake can make the parked driver runnable. The driver observes QUIC closure.
    let cause = within::<R, _>(driver_fut).await;
    assert_application_close(&cause, code);
    let Err(OpenRejection::Failed(cause)) = within::<R, _>(started).await else {
        panic!("A must receive OpenRejection::Failed after writing HEADERS");
    };
    assert_application_close(&cause, code);
    assert!(peer.accept_bi().await.is_err());
    assert_eq!(streams.load(Ordering::SeqCst), 0);
}
