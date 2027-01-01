use std::time::Duration;

use aioduct::{Http3Mode, TokioClient, body::StreamingBody};
use bytes::{Buf as _, Bytes};

fn h3_client(write_timeout: Duration) -> Result<TokioClient, aioduct::AioductError> {
    TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(Http3Mode::Strict)
        .write_timeout(write_timeout)
        .timeout(Duration::from_secs(5))
        .build()
}

async fn stream_ordered_chunks() -> Result<(), aioduct::AioductError> {
    const CHUNKS: u32 = 8;
    let (address, _, _) =
        aioduct_test_server::h3::h3_server_streaming(|_request, mut stream| async move {
            let mut expected = 0_u32;
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                assert_eq!(chunk.get_u32(), expected);
                expected += 1;
            }
            assert_eq!(expected, CHUNKS);
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream.finish().await.unwrap();
        })
        .await;

    let frames = futures_util::stream::iter((0..CHUNKS).map(|index| {
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::copy_from_slice(
            &index.to_be_bytes(),
        )))
    }));
    let body = StreamingBody::new(http_body_util::StreamBody::new(frames));
    let url = format!("https://127.0.0.1:{}/upload", address.port());
    let response = h3_client(Duration::from_secs(1))?
        .post(&url)?
        .body_stream(body)
        .send()
        .await?;

    println!(
        "streamed {CHUNKS} ordered chunks over {:?}: {}",
        response.version(),
        response.status()
    );
    Ok(())
}

async fn demonstrate_write_timeout() -> Result<(), aioduct::AioductError> {
    let (address, _, _) =
        aioduct_test_server::h3::h3_server_streaming(|_request, mut stream| async move {
            while stream.recv_data().await.unwrap_or(None).is_some() {}
        })
        .await;
    let frames =
        futures_util::stream::pending::<Result<hyper::body::Frame<Bytes>, aioduct::AioductError>>();
    let body = StreamingBody::new(http_body_util::StreamBody::new(frames));
    let url = format!("https://127.0.0.1:{}/stalled", address.port());
    let error = h3_client(Duration::from_millis(100))?
        .post(&url)?
        .body_stream(body)
        .send()
        .await
        .expect_err("a stalled body producer must reach the write timeout");
    let inner = error.inner().unwrap_or(&error);
    assert!(inner.is_write_timeout());
    println!("stalled producer failed closed: {error}");
    Ok(())
}

async fn demonstrate_trailers() -> Result<(), aioduct::AioductError> {
    let (address, _, _) =
        aioduct_test_server::h3::h3_server_streaming(|_request, mut stream| async move {
            let mut body_len = 0usize;
            while let Some(chunk) = stream.recv_data().await.unwrap() {
                body_len += chunk.len();
            }
            let trailers = stream.recv_trailers().await.unwrap().unwrap();
            assert_eq!(trailers["x-upload-checksum"], "sha256:demo");
            assert_eq!(body_len, b"payload".len());

            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"verified"))
                .await
                .unwrap();
            let mut resp_trailers = http::HeaderMap::new();
            resp_trailers.insert(
                "x-response-checksum",
                http::HeaderValue::from_static("sha256:verified"),
            );
            stream.send_trailers(resp_trailers).await.unwrap();
            stream.finish().await.unwrap();
        })
        .await;
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-upload-checksum",
        http::HeaderValue::from_static("sha256:demo"),
    );
    let frames = futures_util::stream::iter([
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::from_static(b"payload"))),
        Ok(hyper::body::Frame::trailers(trailers)),
    ]);
    let body = StreamingBody::new(http_body_util::StreamBody::new(frames));
    let url = format!("https://127.0.0.1:{}/trailers", address.port());
    let response = h3_client(Duration::from_secs(1))?
        .post(&url)?
        .body_stream(body)
        .send()
        .await?;

    let mut stream = response.into_bytes_stream();
    let mut received = Vec::new();
    while let Some(chunk) = stream.next().await {
        received.extend_from_slice(&chunk?);
    }
    assert_eq!(received, b"verified");
    let response_trailers = stream
        .trailers()
        .expect("server sent HTTP/3 response trailers");
    assert_eq!(response_trailers["x-response-checksum"], "sha256:verified");
    println!("exchanged HTTP/3 request and response trailers: {response_trailers:?}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    stream_ordered_chunks().await?;
    demonstrate_write_timeout().await?;
    demonstrate_trailers().await?;
    Ok(())
}
