#![cfg(feature = "compio")]

mod forward_local;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};

use aioduct::{
    CONTENT_DIGEST, CompioClient, MessageSignatureBase, MessageSignatureComponent,
    MessageSignatureConfig, sha256_content_digest_value,
};

fn valid_forward_request<B>(mut request: Request<B>) -> Request<B> {
    if request.version() == http::Version::HTTP_11
        && !request.headers().contains_key(http::header::HOST)
    {
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("downstream.test"),
        );
    }
    request
}

fn compio_signature(_: &[u8]) -> Result<Vec<u8>, aioduct::AioductError> {
    Ok(b"compio".to_vec())
}

fn read_raw_request_headers(stream: &mut std::net::TcpStream) {
    use std::io::Read;

    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = Vec::with_capacity(1024);
    let mut buf = [0u8; 512];
    while request.len() < 16 * 1024 {
        let n = stream.read(&mut buf).unwrap();
        assert_ne!(n, 0, "client closed before sending request headers");
        request.extend_from_slice(&buf[..n]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            stream.set_read_timeout(None).unwrap();
            return;
        }
    }
    panic!("request headers exceeded 16 KiB");
}

fn start_server_with_tokio<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(addr).unwrap();

            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let io = aioduct_test_server::TokioIo::new(stream);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = server_http1::Builder::new()
                        .serve_connection(io, service_fn(handler))
                        .await;
                });
            }
        });
    });
    rx.recv().unwrap()
}

#[test]
fn test_compio_async_local_message_signature() {
    let addr = start_server_with_tokio(|req| async move {
        let signature_input = req
            .headers()
            .get("signature-input")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let signature = req
            .headers()
            .get("signature")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "{signature_input}\n{signature}"
        )))))
    });
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let config = MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::method())
            .component(MessageSignatureComponent::request_target());
        let signer = |base: MessageSignatureBase| async move {
            let signature = std::rc::Rc::new((
                base.as_str().contains(r#""@request-target": /signed"#),
                b"local-async".to_vec(),
            ));
            std::future::ready(()).await;
            assert!(signature.as_ref().0);
            Ok::<_, aioduct::AioductError>(signature.as_ref().1.clone())
        };
        let client = CompioClient::builder()
            .message_signature_async(config, signer)
            .build()
            .unwrap();

        let resp = client
            .get(&format!("http://{addr}/signed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        let body = resp.text().await.unwrap();
        assert!(body.contains("sig1="), "{body}");
        assert!(body.contains("sig1=:bG9jYWwtYXN5bmM=:"), "{body}");
    });
}

#[test]
fn explicit_h3_on_local_returns_unsupported_before_dialing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::new();
        let error = client
            .get(&format!("https://{}/", listener.local_addr().unwrap()))
            .unwrap()
            .version(http::Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(error.url().is_some(), "expected URL context on {error:?}");
        assert!(
            matches!(error.inner(), Some(aioduct::AioductError::Unsupported(_))),
            "{error:?}"
        );
    });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn compio_uploads_non_send_streaming_body_and_local_multipart_with_write_timeout() {
    use std::cell::Cell;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};

    struct LocalChunksBody {
        chunks: std::vec::IntoIter<Bytes>,
        polls: Rc<Cell<usize>>,
    }

    impl http_body::Body for LocalChunksBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.polls.set(self.polls.get() + 1);
            match self.chunks.next() {
                Some(chunk) => Poll::Ready(Some(Ok(http_body::Frame::data(chunk)))),
                None => Poll::Ready(None),
            }
        }
    }

    struct LocalPendingBody(Rc<Cell<usize>>);

    impl http_body::Body for LocalPendingBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.0.set(self.0.get() + 1);
            Poll::Pending
        }
    }

    let addr = start_server_with_tokio(|req| async move {
        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let mut resp = Response::new(Full::new(body));
        if !content_type.is_empty() {
            resp.headers_mut().insert(
                "x-echo-content-type",
                http::HeaderValue::from_str(&content_type).unwrap(),
            );
        }
        Ok::<_, Infallible>(resp)
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::new();

        // 1. Direct !Send StreamingBody<LocalMode> upload (with write_timeout enabled).
        let polls = Rc::new(Cell::new(0));
        let body = aioduct::body::StreamingBody::local(LocalChunksBody {
            chunks: vec![
                Bytes::from_static(b"compio-"),
                Bytes::from_static(b"local-"),
                Bytes::from_static(b"stream"),
            ]
            .into_iter(),
            polls: Rc::clone(&polls),
        });
        let resp = client
            .post(&format!("http://{addr}/upload"))
            .unwrap()
            .write_timeout(Duration::from_secs(5))
            .body_stream(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "compio-local-stream");
        assert!(polls.get() >= 3);

        // 2. LocalMode Multipart mixing buffered parts + !Send streaming part.
        let mp_polls = Rc::new(Cell::new(0));
        let part_stream = aioduct::body::StreamingBody::local(LocalChunksBody {
            chunks: vec![Bytes::from_static(b"part-one-"), Bytes::from_static(b"two")].into_iter(),
            polls: Rc::clone(&mp_polls),
        });
        let form = aioduct::Multipart::local()
            .with_boundary("COMPIO_LOCAL_MP")
            .unwrap()
            .text("field", "hello")
            .part(
                aioduct::Part::stream("upload", part_stream)
                    .file_name("local.bin")
                    .mime_str("application/octet-stream"),
            );
        let resp = client
            .post(&format!("http://{addr}/multipart"))
            .unwrap()
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-echo-content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "multipart/form-data; boundary=\"COMPIO_LOCAL_MP\""
        );
        let echoed = resp.text().await.unwrap();
        assert!(echoed.contains("name=\"field\"\r\n\r\nhello\r\n"), "{echoed}");
        assert!(
            echoed.contains("name=\"upload\"; filename=\"local.bin\"\r\nContent-Type: application/octet-stream\r\n\r\npart-one-two\r\n"),
            "{echoed}"
        );
        assert!(mp_polls.get() >= 2);

        // 3. Stalled !Send StreamingBody<LocalMode> triggers WriteTimeout.
        let stalled_polls = Rc::new(Cell::new(0));
        let stalled = aioduct::body::StreamingBody::local(LocalPendingBody(Rc::clone(&stalled_polls)));
        let err = client
            .post(&format!("http://{addr}/stalled"))
            .unwrap()
            .write_timeout(Duration::from_millis(80))
            .body_stream(stalled)
            .send()
            .await
            .unwrap_err();
        assert!(
            err.inner().unwrap_or(&err).is_write_timeout(),
            "expected WriteTimeout, got {err:?}"
        );
        assert!(stalled_polls.get() >= 1);
    });
}
