use std::convert::Infallible;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;

#[tokio::test]
async fn redirect_307_preserves_get() {
    let (addr, _counter) = h1_server_with(|req| async move {
        assert_eq!(req.method(), "GET");
        if req.uri().path() == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(307)
                    .header("location", "/dst")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            assert_eq!(req.uri().path(), "/dst");
            Ok(Response::new(Full::new(Bytes::from("arrived"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "arrived");
}

#[tokio::test]
async fn redirect_uses_configured_method() {
    let (addr, _counter) = h1_server_with(|req| async move {
        assert_eq!(req.method(), http::Method::POST);
        Ok::<_, Infallible>(
            Response::builder()
                .status(302)
                .header("location", "/dst")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let policy_method = std::sync::Arc::new(std::sync::Mutex::new(None));
    let seen_method = policy_method.clone();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .redirect_policy(aioduct::RedirectPolicy::custom(move |_, _, _, method| {
            *seen_method.lock().unwrap() = Some(method.clone());
            aioduct::RedirectAction::Stop
        }))
        .build()
        .unwrap();
    let response = client
        .post(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::FOUND);
    assert_eq!(
        policy_method.lock().unwrap().as_ref(),
        Some(&http::Method::POST)
    );
}

#[tokio::test]
async fn redirect_308_preserves_get() {
    let (addr, _counter) = h1_server_with(|req| async move {
        assert_eq!(req.method(), "GET");
        if req.uri().path() == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(308)
                    .header("location", "/dst")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            assert_eq!(req.uri().path(), "/dst");
            Ok(Response::new(Full::new(Bytes::from("arrived"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "arrived");
}

#[tokio::test]
async fn redirect_307_preserves_buffered_body_with_configured_headers() {
    let (addr, _counter) = h1_server_with(|req| async move {
        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(req.headers()["x-request"], "applied");
        let path = req.uri().path().to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "buffered payload");

        Ok::<_, Infallible>(if path == "/start" {
            Response::builder()
                .status(307)
                .header("location", "/dst")
                .body(Full::new(Bytes::new()))
                .unwrap()
        } else {
            assert_eq!(path, "/dst");
            Response::new(Full::new(Bytes::from_static(b"arrived")))
        })
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .default_headers(http::HeaderMap::from_iter([(
            http::header::HeaderName::from_static("x-request"),
            http::HeaderValue::from_static("applied"),
        )]))
        .build()
        .unwrap();
    let response = client
        .post(&format!("http://{addr}/start"))
        .unwrap()
        .body("buffered payload")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "arrived");
}
