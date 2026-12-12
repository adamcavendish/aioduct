use aioduct::{HttpClient, RequestBuilderExt, ResponseExt};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue, LOCATION, PROXY_AUTHORIZATION};
use http::{Response, StatusCode};
use http_body_util::Full;

aioduct_test_support::native_client_tests!(
    cross_origin_strips_authorization,
    cross_origin_strips_cookie,
    cross_origin_strips_proxy_authorization,
    cross_origin_strips_sensitive_value,
    cross_origin_preserves_unregistered_header,
);

async fn redirected_header<C: HttpClient>(
    client: C,
    name: HeaderName,
    configure: impl FnOnce(C::RequestBuilder) -> C::RequestBuilder,
) -> String {
    let original_name = name.clone();
    let target = H1Server::spawn(move |req| {
        let header = req
            .headers()
            .get(&name)
            .map(|value| Bytes::copy_from_slice(value.as_bytes()))
            .unwrap_or_else(|| Bytes::from_static(b"absent"));
        async move { Ok(Response::new(Full::new(header))) }
    });
    let location = format!("http://{}/final", target.addr);
    let origin = H1Server::spawn(move |req| {
        assert!(
            req.headers().contains_key(&original_name),
            "missing {original_name} on the original request"
        );
        let response = Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, location.as_str())
            .body(Full::new(Bytes::new()))
            .unwrap();
        async move { Ok(response) }
    });
    let request = client
        .get(&format!("http://{}/start", origin.addr))
        .unwrap();
    let response = configure(request).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(target.counter.requests(), 1);
    response.text().await.unwrap()
}

async fn cross_origin_strips_authorization(client: impl HttpClient) {
    let value =
        redirected_header(client, AUTHORIZATION, |req| req.bearer_auth("secret-token")).await;
    assert_eq!(value, "absent");
}

async fn cross_origin_strips_cookie(client: impl HttpClient) {
    let value = redirected_header(client, COOKIE, |req| {
        req.header(COOKIE, HeaderValue::from_static("session=abc"))
    })
    .await;
    assert_eq!(value, "absent");
}

async fn cross_origin_strips_proxy_authorization(client: impl HttpClient) {
    let value = redirected_header(client, PROXY_AUTHORIZATION, |req| {
        req.header(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        )
    })
    .await;
    assert_eq!(value, "absent");
}

async fn cross_origin_strips_sensitive_value(client: impl HttpClient) {
    let mut secret = HeaderValue::from_static("secret");
    secret.set_sensitive(true);
    let name = HeaderName::from_static("x-secret");
    let value = redirected_header(client, name.clone(), |req| req.header(name, secret)).await;
    assert_eq!(value, "absent");
}

async fn cross_origin_preserves_unregistered_header(client: impl HttpClient) {
    let name = HeaderName::from_static("x-custom-header");
    let value = redirected_header(client, name.clone(), |req| {
        req.header(name, HeaderValue::from_static("custom-value"))
    })
    .await;
    assert_eq!(value, "custom-value");
}
