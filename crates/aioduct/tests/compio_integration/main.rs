#![cfg(feature = "compio")]

mod chunk_download;
#[cfg(feature = "rustls")]
mod connect_tunnel;
mod connection_deadline;
mod forward_local;
mod forward_upgrades;
mod forwarding;
mod proxy_local;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};

use aioduct::runtime::compio_rt::CompioRuntime;
use aioduct::{
    CONTENT_DIGEST, CompioClient, HttpEngine, MessageSignatureBase, MessageSignatureComponent,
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

async fn hello(_req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::new(Full::new(Bytes::from("hello aioduct"))))
}

fn compio_signature(_: &[u8]) -> Result<Vec<u8>, aioduct::AioductError> {
    Ok(b"compio".to_vec())
}

fn start_server_tokio() -> SocketAddr {
    start_server_with_tokio(|req| async { hello(req).await })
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
