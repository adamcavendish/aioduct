use std::net::TcpListener;
use std::time::Duration;

use aioduct::{
    AioductError, HttpClient, ProxyConfig, RequestBuilderExt, ResponseExt, RuntimeCompletion,
};
use aioduct_test_server::h1::{H1Server, hello};
use base64::engine::{Engine, general_purpose::STANDARD};
use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};

async fn basic_get(client: impl HttpClient) {
    let server = H1Server::spawn(hello);
    let response = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "hello aioduct");
}

async fn reuses_connection_after_reading_body(client: impl HttpClient) {
    let server = H1Server::spawn(hello);
    let url = format!("http://{}/", server.addr);
    for _ in 0..2 {
        let response = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
    }
    assert_eq!(server.counter.requests(), 2);
    assert_eq!(server.counter.connections(), 1);
}

async fn head_has_headers_without_body(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        Ok(Response::builder()
            .header("x-method", req.method().as_str())
            .header("content-length", "1000")
            .body(Full::new(Bytes::new()))
            .unwrap())
    });
    let response = client
        .head(&format!("http://{}/", server.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-method"], "HEAD");
    assert_eq!(response.headers()["content-length"], "1000");
    assert!(response.bytes().await.unwrap().is_empty());
}

async fn multiple_values_for_one_header(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        let values: Vec<_> = req
            .headers()
            .get_all("x-multi")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        Ok(Response::new(Full::new(Bytes::from(values.join(",")))))
    });
    let mut headers = HeaderMap::new();
    headers.append("x-multi", HeaderValue::from_static("a"));
    headers.append("x-multi", HeaderValue::from_static("b"));
    let response = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .headers(headers)
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "a,b");
}

async fn connection_refused(client: impl HttpClient) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let result = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .send()
        .await;
    assert!(matches!(result, Err(error) if error.is_connect()));
}

fn echo_header(name: HeaderName) -> H1Server {
    H1Server::spawn(move |req| {
        let value = req
            .headers()
            .get(&name)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("missing"));
        async move {
            Ok(Response::new(Full::new(Bytes::copy_from_slice(
                value.as_bytes(),
            ))))
        }
    })
}

fn spawn_post_echo_server() -> H1Server {
    H1Server::spawn(|req| async move {
        assert_eq!(req.method(), http::Method::POST);
        Ok(Response::new(Full::new(
            req.collect().await.unwrap().to_bytes(),
        )))
    })
}

fn spawn_proxy_auth_fixture() -> (H1Server, H1Server, ProxyConfig) {
    let target = H1Server::spawn(hello);
    let password = aioduct_test_support::random_password();
    let credentials = STANDARD.encode(format!("user:{password}"));
    let proxy = H1Server::connect_proxy(target.addr, format!("Basic {credentials}"));
    let config = ProxyConfig::http(&format!("http://{}", proxy.addr))
        .unwrap()
        .basic_auth("user", &password);
    (target, proxy, config)
}

fn spawn_fixed_length_server(len: usize) -> H1Server {
    H1Server::spawn(
        move |_| async move { Ok(Response::new(Full::new(Bytes::from("x".repeat(len))))) },
    )
}

fn spawn_not_found_server() -> H1Server {
    H1Server::spawn(|_| async {
        Ok(Response::builder()
            .status(404)
            .body(Full::new(Bytes::from("not found")))
            .unwrap())
    })
}

fn assert_https_only_error(error: &AioductError, server: &H1Server) {
    assert!(matches!(
        error.inner().unwrap_or(error),
        AioductError::HttpsOnly(_)
    ));
    assert!(error.to_string().to_lowercase().contains("https"));
    assert_eq!(server.counter.connections(), 0);
}

// These cases exercise concrete HttpEngineSend request methods and native response metadata.
#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_basic_request_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use super::super::super::{
                    AUTHORIZATION,
                    H1Server,
                    HeaderMap,
                    HeaderName,
                    HeaderValue,
                    RuntimeCompletion,
                    StatusCode,
                    USER_AGENT,
                    assert_https_only_error,
                    echo_header,
                    hello,
                    spawn_fixed_length_server,
                    spawn_not_found_server,
                    spawn_post_echo_server,
                    spawn_proxy_auth_fixture,
                };
                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    basic_get,
                    reuses_connection_after_reading_body,
                    head_has_headers_without_body,
                    multiple_values_for_one_header,
                    connection_refused,
                );

                #[test]
                fn post_echo() {
                    $runtime::block_on(async {
                        let server = spawn_post_echo_server();
                        let response = Client::new()
                            .post(&format!("http://{}/", server.addr))
                            .unwrap()
                            .body("echo me")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "echo me");
                    })
                    .unwrap();
                }

                #[test]
                fn default_headers() {
                    $runtime::block_on(async {
                        let server = echo_header(HeaderName::from_static("x-default"));
                        let mut headers = HeaderMap::new();
                        headers.insert("x-default", HeaderValue::from_static("from-client"));
                        let client = Client::builder().default_headers(headers).build().unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "from-client");
                    })
                    .unwrap();
                }

                #[test]
                fn request_header_overrides_default() {
                    $runtime::block_on(async {
                        let server = echo_header(AUTHORIZATION);
                        let mut headers = HeaderMap::new();
                        headers.insert(AUTHORIZATION, HeaderValue::from_static("default-token"));
                        let client = Client::builder().default_headers(headers).build().unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .header(AUTHORIZATION, HeaderValue::from_static("override-token"))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "override-token");
                    })
                    .unwrap();
                }

                #[test]
                fn custom_header() {
                    $runtime::block_on(async {
                        let server = echo_header(HeaderName::from_static("x-custom"));
                        let response = Client::new()
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .header_str("x-custom", "test-value")
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "test-value");
                    })
                    .unwrap();
                }

                #[test]
                fn user_agent_from_builder() {
                    $runtime::block_on(async {
                        let server = echo_header(USER_AGENT);
                        let client = Client::builder()
                            .user_agent("aioduct-test-agent")
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "aioduct-test-agent");
                    })
                    .unwrap();
                }

                #[test]
                fn https_only_rejects_http_before_connecting() {
                    $runtime::block_on(async {
                        let server = H1Server::spawn(hello);
                        let client = Client::builder().https_only(true).build().unwrap();
                        let error = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_https_only_error(&error, &server);
                    })
                    .unwrap();
                }

                #[test]
                fn proxy_auth_for_plain_http() {
                    $runtime::block_on(async {
                        let (target, proxy, config) = spawn_proxy_auth_fixture();
                        let client = Client::builder().proxy(config).build().unwrap();
                        let response = client
                            .get(&format!("http://{}/test", target.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(proxy.counter.requests(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn remote_addr_and_content_length() {
                    $runtime::block_on(async {
                        let server = spawn_fixed_length_server(42);
                        let response = Client::new()
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.remote_addr(), Some(server.addr));
                        assert_eq!(response.content_length(), Some(42));
                    })
                    .unwrap();
                }

                #[test]
                fn error_for_status() {
                    $runtime::block_on(async {
                        let server = spawn_not_found_server();
                        let response = Client::new()
                            .get(&format!("http://{}/missing", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::NOT_FOUND);
                        assert_eq!(
                            response.error_for_status().unwrap_err().status(),
                            Some(StatusCode::NOT_FOUND)
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_basic_request_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_basic_request_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use super::super::super::{
                AUTHORIZATION, H1Server, HeaderMap, HeaderName, HeaderValue, RuntimeCompletion,
                StatusCode, USER_AGENT, assert_https_only_error, echo_header, hello,
                spawn_fixed_length_server, spawn_not_found_server, spawn_post_echo_server,
                spawn_proxy_auth_fixture,
            };
            use aioduct::CompioClient as Client;
            use aioduct::runtime::CompioRuntime;

            aioduct_test_support::native_client_cases!(
                CompioRuntime,
                CompioClient;
                basic_get,
                reuses_connection_after_reading_body,
                head_has_headers_without_body,
                multiple_values_for_one_header,
                connection_refused,
            );

            #[test]
            fn post_echo() {
                CompioRuntime::block_on(async {
                    let server = spawn_post_echo_server();
                    let response = Client::new()
                        .post_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .body("echo me")
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "echo me");
                })
                .unwrap();
            }

            #[test]
            fn default_headers() {
                CompioRuntime::block_on(async {
                    let server = echo_header(HeaderName::from_static("x-default"));
                    let mut headers = HeaderMap::new();
                    headers.insert("x-default", HeaderValue::from_static("from-client"));
                    let client = Client::builder()
                        .default_headers(headers)
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.text().await.unwrap(), "from-client");
                })
                .unwrap();
            }

            #[test]
            fn request_header_overrides_default() {
                CompioRuntime::block_on(async {
                    let server = echo_header(AUTHORIZATION);
                    let mut headers = HeaderMap::new();
                    headers.insert(AUTHORIZATION, HeaderValue::from_static("default-token"));
                    let client = Client::builder()
                        .default_headers(headers)
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .header(AUTHORIZATION, HeaderValue::from_static("override-token"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.text().await.unwrap(), "override-token");
                })
                .unwrap();
            }

            #[test]
            fn custom_header() {
                CompioRuntime::block_on(async {
                    let server = echo_header(HeaderName::from_static("x-custom"));
                    let response = Client::new()
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .header_str("x-custom", "test-value")
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.text().await.unwrap(), "test-value");
                })
                .unwrap();
            }

            #[test]
            fn user_agent_from_builder() {
                CompioRuntime::block_on(async {
                    let server = echo_header(USER_AGENT);
                    let client = Client::builder()
                        .user_agent("aioduct-test-agent")
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.text().await.unwrap(), "aioduct-test-agent");
                })
                .unwrap();
            }

            #[test]
            fn https_only_rejects_http_before_connecting() {
                CompioRuntime::block_on(async {
                    let server = H1Server::spawn(hello);
                    let client = Client::builder().https_only(true).build_local().unwrap();
                    let error = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap_err();
                    assert_https_only_error(&error, &server);
                })
                .unwrap();
            }

            #[test]
            fn proxy_auth_for_plain_http() {
                CompioRuntime::block_on(async {
                    let (target, proxy, config) = spawn_proxy_auth_fixture();
                    let client = Client::builder().proxy(config).build_local().unwrap();
                    let response = client
                        .get_local(&format!("http://{}/test", target.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    assert_eq!(proxy.counter.requests(), 1);
                })
                .unwrap();
            }

            #[test]
            fn remote_addr_and_content_length() {
                CompioRuntime::block_on(async {
                    let server = spawn_fixed_length_server(42);
                    let response = Client::new()
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.remote_addr(), Some(server.addr));
                    assert_eq!(response.content_length(), Some(42));
                })
                .unwrap();
            }

            #[test]
            fn error_for_status() {
                CompioRuntime::block_on(async {
                    let server = spawn_not_found_server();
                    let response = Client::new()
                        .get_local(&format!("http://{}/missing", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::NOT_FOUND);
                    assert_eq!(
                        response.error_for_status().unwrap_err().status(),
                        Some(StatusCode::NOT_FOUND)
                    );
                })
                .unwrap();
            }
        }
    }
}
