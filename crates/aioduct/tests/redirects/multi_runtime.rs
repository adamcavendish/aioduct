use aioduct::{AioductError, HttpClient, RequestBuilderExt, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::header::{ETAG, IF_NONE_MATCH, LOCATION};
use http::{Response, StatusCode};
use http_body_util::Full;

aioduct_test_support::native_client_tests!(
    follows_absolute_302,
    follows_relative_302,
    cross_origin_303_changes_post_to_get,
    not_modified_is_not_a_redirect,
);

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

macro_rules! configured_redirects {
    ($name:ident, $runtime:ident, $client:ident, $build:ident) => {
        mod $name {
            use super::*;
            use aioduct::runtime::$runtime;
            use aioduct::$client as Client;

            #[test]
            fn redirect_limit() {
                $runtime::block_on(async {
                    let client = Client::builder().max_redirects(3).$build().unwrap();
                    rejects_loop(client).await;
                })
                .unwrap();
            }

            #[cfg(feature = "rustls")]
            #[test]
            fn https_only_rejects_downgrade_before_contacting_http_target() {
                $runtime::block_on(async {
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
                    let tls = aioduct_test_server::tls::make_client_config(&cert);
                    let client = Client::builder()
                        .tls(aioduct::tls::RustlsConnector::new(tls))
                        .https_only(true)
                        .address_family(aioduct::AddressFamily::Ipv4Only)
                        .$build()
                        .unwrap();
                    let url = format!("https://localhost:{}/start", origin.addr.port());
                    let error = HttpClient::get(&client, &url)
                        .unwrap()
                        .send()
                        .await
                        .unwrap_err();
                    assert!(
                        matches!(error.inner().unwrap_or(&error), AioductError::HttpsOnly(_)),
                        "{error:?}"
                    );
                    assert_eq!(origin.counter.requests(), 1);
                    assert_eq!(target.counter.connections(), 0);
                })
                .unwrap();
            }
        }
    };
}

#[cfg(feature = "tokio")]
configured_redirects!(tokio, TokioRuntime, TokioClient, build);
#[cfg(feature = "smol")]
configured_redirects!(smol, SmolRuntime, SmolClient, build);
#[cfg(feature = "compio")]
configured_redirects!(compio, CompioRuntime, CompioClient, build_local);
