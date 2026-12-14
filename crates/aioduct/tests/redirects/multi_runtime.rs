use aioduct::{AioductError, HttpClient, RequestBuilderExt, ResponseExt};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::header::{ETAG, IF_NONE_MATCH, LOCATION};
use http::{Response, StatusCode};
use http_body_util::Full;

pub(super) fn redirect(status: StatusCode, location: String) -> H1Server {
    H1Server::spawn(move |_| {
        let response = Response::builder()
            .status(status)
            .header(LOCATION, location.as_str())
            .body(Full::new(Bytes::new()))
            .unwrap();
        async move { Ok(response) }
    })
}

async fn follows_absolute_302(client: impl HttpClient) {
    let target = H1Server::spawn(hello);
    let origin = redirect(StatusCode::FOUND, format!("http://{}/", target.addr));
    let response = client
        .get(&format!("http://{}/start", origin.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "hello aioduct");
}

async fn follows_relative_302(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        match req.uri().path() {
            "/redirect" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "/final")
                .body(Full::new(Bytes::new()))
                .unwrap()),
            "/final" => Ok(Response::new(Full::new(Bytes::from("final destination")))),
            path => panic!("unexpected redirect path {path}"),
        }
    });
    let response = client
        .get(&format!("http://{}/redirect", server.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "final destination");
}

async fn cross_origin_303_changes_post_to_get(client: impl HttpClient) {
    let target = H1Server::spawn(|req| async move {
        Ok(Response::new(Full::new(Bytes::from(
            req.method().to_string(),
        ))))
    });
    let origin = redirect(StatusCode::SEE_OTHER, format!("http://{}/", target.addr));
    let response = client
        .post(&format!("http://{}/", origin.addr))
        .unwrap()
        .body("some body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "GET");
}

async fn not_modified_is_not_a_redirect(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        assert_eq!(req.headers()[IF_NONE_MATCH], "W/\"abc\"");
        Ok(Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(ETAG, "W/\"abc\"")
            .body(Full::new(Bytes::new()))
            .unwrap())
    });
    let response = client
        .get(&format!("http://{}/resource", server.addr))
        .unwrap()
        .header(IF_NONE_MATCH, "W/\"abc\"".parse().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()[ETAG], "W/\"abc\"");
    assert_eq!(server.counter.requests(), 1);
}

async fn rejects_loop(client: impl HttpClient) {
    let server = redirect(StatusCode::FOUND, "/loop".into());
    let result = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .send()
        .await;
    let Err(error) = result else {
        panic!("expected redirect limit error")
    };
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::TooManyRedirects(3)
        ),
        "{error:?}"
    );
}

#[cfg(feature = "rustls")]
struct HttpsDowngradeFixture {
    origin: H1Server,
    target: H1Server,
    tls: aioduct::tls::RustlsConnector,
}

#[cfg(feature = "rustls")]
impl HttpsDowngradeFixture {
    fn spawn() -> Self {
        let target = H1Server::spawn(hello);
        let location = format!("http://{}/landing", target.addr);
        let (origin, cert) = H1Server::spawn_tls(move |_| {
            let location = location.clone();
            async move {
                Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, location)
                    .body(Full::new(Bytes::new()))
                    .unwrap())
            }
        });
        let tls =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        Self {
            origin,
            target,
            tls,
        }
    }

    fn tls_connector(&self) -> aioduct::tls::RustlsConnector {
        self.tls.clone()
    }

    async fn assert_rejected(&self, client: impl HttpClient) {
        let url = format!("https://localhost:{}/start", self.origin.addr.port());
        let Err(error) = client.get(&url).unwrap().send().await else {
            panic!("expected HttpsOnly error for downgrade redirect");
        };
        assert!(
            matches!(error.inner().unwrap_or(&error), AioductError::HttpsOnly(_)),
            "{error:?}"
        );
        assert_eq!(self.origin.counter.requests(), 1);
        assert_eq!(self.target.counter.connections(), 0);
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_redirect_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::RuntimeCompletion as _;

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    follows_absolute_302,
                    follows_relative_302,
                    cross_origin_303_changes_post_to_get,
                    not_modified_is_not_a_redirect,
                );

                #[test]
                fn redirect_limit() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder().max_redirects(3).build().unwrap();
                        super::super::super::rejects_loop(client).await;
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::RuntimeCompletion as _;

                #[test]
                fn https_only_rejects_downgrade_before_contacting_http_target() {
                    aioduct::runtime::$runtime::block_on(async {
                        let fixture = super::super::super::HttpsDowngradeFixture::spawn();
                        let client = aioduct::$client::builder()
                            .tls(fixture.tls_connector())
                            .https_only(true)
                            .address_family(aioduct::AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        fixture.assert_rejected(client).await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_redirect_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_redirect_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use aioduct::RuntimeCompletion as _;

            aioduct_test_support::native_client_cases!(
                CompioRuntime,
                CompioClient;
                follows_absolute_302,
                follows_relative_302,
                cross_origin_303_changes_post_to_get,
                not_modified_is_not_a_redirect,
            );

            #[test]
            fn redirect_limit() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let client = aioduct::CompioClient::builder()
                        .max_redirects(3)
                        .build_local()
                        .unwrap();
                    super::super::super::rejects_loop(client).await;
                })
                .unwrap();
            }
        }

        #[cfg(feature = "rustls")]
        mod tls {
            use aioduct::RuntimeCompletion as _;

            #[test]
            fn https_only_rejects_downgrade_before_contacting_http_target() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let fixture = super::super::super::HttpsDowngradeFixture::spawn();
                    let client = aioduct::CompioClient::builder()
                        .tls(fixture.tls_connector())
                        .https_only(true)
                        .address_family(aioduct::AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    fixture.assert_rejected(client).await;
                })
                .unwrap();
            }
        }
    }
}
