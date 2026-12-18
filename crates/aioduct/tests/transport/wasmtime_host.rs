//! Multi-runtime contract tests for the host-side `wasmtime` WASI HTTP adapter.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use aioduct::wasmtime::{ExactOriginPolicy, WasiHttpHost};
use aioduct_test_server::h1::{H1Server, echo, hello};
use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderValue};
use http_body_util::{BodyExt, Empty, Full};
use wasmtime_wasi_http::p2::body::HyperOutgoingBody;
use wasmtime_wasi_http::{Error as ErrorCode, RequestOptions, WasiHttpHooks};

type HostFactory = fn(ExactOriginPolicy) -> WasiHttpHost;

fn run_host_future<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("host test runtime should start")
        .block_on(future);
}

fn default_options() -> RequestOptions {
    RequestOptions {
        connect_timeout: Some(Duration::from_secs(5)),
        first_byte_timeout: Some(Duration::from_secs(5)),
        between_bytes_timeout: Some(Duration::from_secs(5)),
    }
}

fn empty_body() -> HyperOutgoingBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn full_body(bytes: &'static [u8]) -> HyperOutgoingBody {
    Full::new(Bytes::from_static(bytes))
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn ready_done() -> Box<dyn Future<Output = Result<(), ErrorCode>> + Send> {
    Box::new(async { Ok(()) })
}

fn run_forwards_allowed_origin_with_injected_header_and_body(build_host: HostFactory) {
    let server = H1Server::spawn(echo);
    let origin = format!("http://{}", server.addr);
    let policy = ExactOriginPolicy::new(&origin)
        .expect("origin policy should parse")
        .inject_header(AUTHORIZATION, HeaderValue::from_static("Bearer host-token"));
    let mut host = build_host(policy);

    run_host_future(async move {
        let request = hyper::Request::builder()
            .method(http::Method::POST)
            .uri(format!("{origin}/submit"))
            .body(full_body(b"guest-payload"))
            .expect("request should build");

        let (response, completion) =
            Pin::from(host.send_request(request, Some(default_options()), ready_done()))
                .await
                .expect("allowed origin request should succeed");

        assert_eq!(response.status(), http::StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("response body should collect")
            .to_bytes();
        Pin::from(completion)
            .await
            .expect("host response completion should succeed");

        let text = String::from_utf8(body.to_vec()).expect("echo response should be UTF-8");
        assert!(text.contains("method=POST"), "unexpected echo:\n{text}");
        assert!(text.contains("path=/submit"), "unexpected echo:\n{text}");
        assert!(
            text.contains("authorization: Bearer host-token"),
            "missing host-injected header:\n{text}"
        );
        assert!(
            text.contains("body=guest-payload"),
            "missing forwarded body:\n{text}"
        );
    });

    assert_eq!(server.counter.requests(), 1);
}

fn run_rejects_disallowed_origin_and_protected_header_before_transport(build_host: HostFactory) {
    let server = H1Server::spawn(hello);
    let origin = format!("http://{}", server.addr);
    let policy = ExactOriginPolicy::new(&origin)
        .expect("origin policy should parse")
        .inject_header(AUTHORIZATION, HeaderValue::from_static("Bearer host-token"));
    let mut host = build_host(policy);

    run_host_future(async move {
        let wrong_origin = hyper::Request::builder()
            .method(http::Method::GET)
            .uri("http://127.0.0.1:9/denied")
            .body(empty_body())
            .expect("request should build");
        let Err(err) =
            Pin::from(host.send_request(wrong_origin, Some(default_options()), ready_done())).await
        else {
            panic!("disallowed origin must be rejected");
        };
        assert!(
            matches!(err, ErrorCode::HttpRequestDenied),
            "expected HttpRequestDenied, got {err:?}"
        );

        let spoofed_header = hyper::Request::builder()
            .method(http::Method::GET)
            .uri(format!("{origin}/spoof"))
            .header(AUTHORIZATION, "Bearer guest-spoof")
            .body(empty_body())
            .expect("request should build");
        let Err(err) =
            Pin::from(host.send_request(spoofed_header, Some(default_options()), ready_done()))
                .await
        else {
            panic!("guest-supplied protected header must be rejected");
        };
        assert!(
            matches!(err, ErrorCode::HttpRequestDenied),
            "expected HttpRequestDenied, got {err:?}"
        );
    });

    assert_eq!(
        server.counter.requests(),
        0,
        "denied requests must not reach the upstream server"
    );
}

fn run_enforces_host_response_body_limit(build_host: HostFactory) {
    let server = H1Server::spawn(hello);
    let origin = format!("http://{}", server.addr);
    // `hello` returns "hello aioduct" (13 bytes), exceeding the 8-byte cap.
    let policy = ExactOriginPolicy::new(&origin)
        .expect("origin policy should parse")
        .body_limit(8);
    let mut host = build_host(policy);

    run_host_future(async move {
        let request = hyper::Request::builder()
            .method(http::Method::GET)
            .uri(format!("{origin}/limited"))
            .body(empty_body())
            .expect("request should build");
        let (response, completion) =
            Pin::from(host.send_request(request, Some(default_options()), ready_done()))
                .await
                .expect("response headers should arrive before body limit triggers");
        assert_eq!(response.status(), http::StatusCode::OK);

        let err = response
            .into_body()
            .collect()
            .await
            .expect_err("oversized response body must be rejected");
        assert!(
            matches!(err, ErrorCode::HttpResponseBodySize(_)),
            "expected HttpResponseBodySize, got {err:?}"
        );
        Pin::from(completion)
            .await
            .expect("completion future should finish cleanly");
    });

    assert_eq!(server.counter.requests(), 1);
}

#[cfg(feature = "tokio")]
fn build_tokio_host(policy: ExactOriginPolicy) -> WasiHttpHost {
    WasiHttpHost::builder()
        .transport_builder(aioduct::TokioClient::builder())
        .policy(policy)
        .build()
        .expect("tokio wasmtime host should build")
}

#[cfg(feature = "smol")]
fn build_smol_host(policy: ExactOriginPolicy) -> WasiHttpHost {
    let transport = aioduct::SmolClient::builder()
        .build()
        .expect("smol transport should build");
    WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("smol wasmtime host should build")
}

#[cfg(feature = "compio")]
fn build_compio_host(policy: ExactOriginPolicy) -> WasiHttpHost {
    let transport =
        aioduct::wasmtime::CompioHostTransport::new().expect("compio host transport should spawn");
    WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("compio wasmtime host should build")
}

macro_rules! wasmtime_contract {
    ($name:ident, $factory:ident) => {
        mod $name {
            mod wasmtime {
                use super::super::super::{
                    run_enforces_host_response_body_limit,
                    run_forwards_allowed_origin_with_injected_header_and_body,
                    run_rejects_disallowed_origin_and_protected_header_before_transport, $factory,
                };

                #[test]
                fn forwards_allowed_origin_with_injected_header_and_body() {
                    run_forwards_allowed_origin_with_injected_header_and_body($factory);
                }

                #[test]
                fn rejects_disallowed_origin_and_protected_header_before_transport() {
                    run_rejects_disallowed_origin_and_protected_header_before_transport($factory);
                }

                #[test]
                fn enforces_host_response_body_limit() {
                    run_enforces_host_response_body_limit($factory);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    wasmtime_contract!(tokio, build_tokio_host);
    #[cfg(feature = "smol")]
    wasmtime_contract!(smol, build_smol_host);
    #[cfg(feature = "compio")]
    wasmtime_contract!(compio, build_compio_host);
}
