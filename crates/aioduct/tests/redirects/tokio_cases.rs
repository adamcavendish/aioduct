use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;

use http_body_util::BodyExt;

#[tokio::test]
async fn test_redirect_invalid_location_stops() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(302)
                .header("location", "http://www.yikes{KABOOM}")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let result = client
        .get(&format!("http://{addr}/yikes"))
        .unwrap()
        .send()
        .await;

    assert!(
        result.is_err(),
        "invalid Location URL should cause an error"
    );
}

#[tokio::test]
async fn test_redirect_loop_returns_error() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(302)
                .header("location", "/loop")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let result = client
        .get(&format!("http://{addr}/loop"))
        .unwrap()
        .send()
        .await;

    assert!(result.is_err(), "redirect loop should return error");
    let err = format!("{}", result.unwrap_err());
    assert!(
        err.contains("too many redirects"),
        "error should mention redirect limit, got: {err}"
    );
}

#[tokio::test]
async fn test_redirect_limit_to_1_ported() {
    let (addr, _counter) = h1_server_with(|req| async move {
        let i: i32 = req
            .uri()
            .path()
            .rsplit('/')
            .next()
            .unwrap()
            .parse::<i32>()
            .unwrap_or(0);

        Ok::<_, Infallible>(
            Response::builder()
                .status(302)
                .header("location", format!("/redirect/{}", i + 1))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .max_redirects(1)
        .build()
        .unwrap();
    let result = client
        .get(&format!("http://{addr}/redirect/0"))
        .unwrap()
        .send()
        .await;

    assert!(
        result.is_err(),
        "should fail after 1 redirect with max_redirects(1)"
    );
}

#[tokio::test]
async fn test_redirect_302_with_set_cookies() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.uri().path() == "/302" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("location", "/dst")
                    .header("set-cookie", "key=value")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            assert_eq!(req.uri().path(), "/dst");
            let cookie = req
                .headers()
                .get("cookie")
                .map(|v| v.to_str().unwrap().to_owned());
            let body = format!("cookie={}", cookie.unwrap_or_else(|| "none".into()));
            Ok(Response::new(Full::new(Bytes::from(body))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cookie_jar(aioduct::CookieJar::new())
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/302"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "cookie=key=value");
}

#[tokio::test]
async fn test_redirect_referer_is_set_when_enabled() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.uri().path() == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("location", "/dst")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            let referer = req
                .headers()
                .get("referer")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_else(|| "none".into());
            Ok(Response::new(Full::new(Bytes::from(referer))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .referer(true)
        .build()
        .unwrap();
    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("/start"),
        "referer should contain original URL, got: {body}"
    );
}

#[tokio::test]
async fn test_redirect_referer_not_set_by_default() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.uri().path() == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("location", "/dst")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            let has_referer = req.headers().get("referer").is_some();
            let body = format!("has_referer={has_referer}");
            Ok(Response::new(Full::new(Bytes::from(body))))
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
    let body = resp.text().await.unwrap();
    assert_eq!(body, "has_referer=false");
}
// Verify redirect limited boundary: RedirectPolicy::limited(3) stops at exactly 3 hops.
#[tokio::test]
async fn redirect_limited_exact_boundary() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/0" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/1")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else if path == "/1" {
            Ok(Response::builder()
                .status(302)
                .header("Location", "/2")
                .body(Full::new(Bytes::new()))
                .unwrap())
        } else if path == "/2" {
            Ok(Response::builder()
                .status(302)
                .header("Location", "/3")
                .body(Full::new(Bytes::new()))
                .unwrap())
        } else if path == "/3" {
            Ok(Response::builder()
                .status(302)
                .header("Location", "/final")
                .body(Full::new(Bytes::new()))
                .unwrap())
        } else {
            Ok(Response::new(Full::new(Bytes::from("final"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .redirect_policy(aioduct::RedirectPolicy::limited(3))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let result = client
        .get(&format!("http://{addr}/0"))
        .unwrap()
        .send()
        .await;

    match result {
        Ok(resp) => {
            if resp.status() == 200 {
                let body = resp.text().await.unwrap();
                if body == "final" {
                    panic!(
                        "BUG: RedirectPolicy::limited(3) followed 4 redirects to reach /final. \
                         Expected to stop after 3."
                    );
                }
            }
        }
        Err(e) => {
            assert!(
                format!("{e}").contains("redirect") || e.is_redirect(),
                "expected redirect error, got: {e}"
            );
        }
    }

    // RedirectPolicy::limited(4) should succeed (exactly 4 redirects to reach /final)
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .redirect_policy(aioduct::RedirectPolicy::limited(4))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/0"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        200,
        "RedirectPolicy::limited(4) should reach /final"
    );
    let body = resp.text().await.unwrap();
    assert_eq!(body, "final", "Limited(4) should reach the final page");
}

// 303 See Other should ALWAYS change to GET regardless of original method.
#[tokio::test]
async fn redirect_303_put_becomes_get() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/submit" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(303)
                    .header("Location", "/result")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            let method = req.method().to_string();
            let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
            Ok(Response::new(Full::new(Bytes::from(format!(
                "method={method} body_len={}",
                body_bytes.len()
            )))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .put(&format!("http://{addr}/submit"))
        .unwrap()
        .body("data")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("method=GET"),
        "303 should always redirect as GET regardless of original method, got: {body}"
    );
    assert!(
        body.contains("body_len=0"),
        "303 should clear body, got: {body}"
    );
}

// Custom headers (non-sensitive) should be preserved across same-origin redirects.
#[tokio::test]
async fn redirect_preserves_custom_headers_same_origin() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/end")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            let custom = req
                .headers()
                .get("x-request-id")
                .map(|v| v.to_str().unwrap_or("").to_string())
                .unwrap_or_default();
            Ok(Response::new(Full::new(Bytes::from(format!(
                "x-request-id={custom}"
            )))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("x-request-id"),
            http::header::HeaderValue::from_static("test-123"),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("x-request-id=test-123"),
        "same-origin redirect should preserve custom headers, got: {body}"
    );
}

// Redirect with whitespace in Location header (curl test42).
#[tokio::test]
async fn redirect_location_with_spaces() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/start" {
            let resp = Response::builder()
                .status(302)
                .header("Location", "/path with spaces/final")
                .body(Full::new(Bytes::new()))
                .unwrap();
            Ok::<_, Infallible>(resp)
        } else {
            Ok(Response::new(Full::new(Bytes::from(format!(
                "path={}",
                req.uri().path()
            )))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let result = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await;

    match result {
        Ok(resp) => {
            assert_eq!(resp.status(), 200);
            let body = resp.text().await.unwrap();
            assert!(
                body.contains("final"),
                "redirect with spaces in Location should be followed, got: {body}"
            );
        }
        Err(e) => {
            panic!(
                "Redirect with spaces in Location failed: {e}. \
                 Curl follows these by percent-encoding the spaces."
            );
        }
    }
}

// Timeout should cover the entire redirect chain, not reset per hop.
#[tokio::test]
async fn timeout_covers_entire_redirect_chain() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/slow1" {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/slow2")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else if path == "/slow2" {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok(Response::builder()
                .status(302)
                .header("Location", "/slow3")
                .body(Full::new(Bytes::new()))
                .unwrap())
        } else if path == "/slow3" {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok(Response::new(Full::new(Bytes::from("done"))))
        } else {
            Ok(Response::new(Full::new(Bytes::from("other"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();

    let result = client
        .get(&format!("http://{addr}/slow1"))
        .unwrap()
        .send()
        .await;

    assert!(
        result.is_err(),
        "BUG: 300ms timeout should fire before 3x150ms redirect chain completes, \
         but request succeeded: status={}",
        result
            .as_ref()
            .map(|r| r.status().to_string())
            .unwrap_or_default()
    );
}

// Redirect chain (multiple hops) should complete correctly.
#[tokio::test]
async fn redirect_multi_hop_chain_completes() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/middle")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else if path == "/middle" {
            Ok(Response::builder()
                .status(302)
                .header("Location", "/end")
                .body(Full::new(Bytes::new()))
                .unwrap())
        } else {
            Ok(Response::new(Full::new(Bytes::from("reached-end"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert_eq!(
        body, "reached-end",
        "redirect chain should complete, got: {body}"
    );
}

// RFC 7231 Section 7.1.2: if the Location header has no fragment, the original
// request's fragment MUST be inherited. Fragments are not sent to the server in
// HTTP, so we verify the final URL on the response side.
#[tokio::test]
async fn redirect_no_default_headers_removes_user_agent_on_final_hop() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/start" {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", "/final")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            let has_user_agent = req.headers().get("user-agent").is_some();
            Ok(Response::new(Full::new(Bytes::from(format!(
                "has_user_agent={has_user_agent}"
            )))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .no_default_headers()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "has_user_agent=false");
}

// Referer is intentionally set on same-scheme HTTP cross-origin redirects
// when enabled; HTTPS→HTTP downgrade suppression is covered in tls.rs.
#[tokio::test]
async fn redirect_referer_set_cross_origin_when_enabled() {
    let (target_addr, _) = h1_server_with(|req| async move {
        let referer = req
            .headers()
            .get("referer")
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "referer={referer}"
        )))))
    })
    .await;

    let (origin_addr, _) = h1_server_with(move |_req| {
        let target = target_addr;
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", format!("http://{target}/dest"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .referer(true)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{origin_addr}/secret-path"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    // Cross-origin HTTP→HTTP Referer must be origin-only (no path).
    // Use exact equality so a path/query leak fails the test.
    assert_eq!(
        body,
        format!("referer=http://{origin_addr}"),
        "referer(true) should set origin-only Referer on HTTP→HTTP cross-origin redirect, got: {body}"
    );
}

// BUG: Redirect with empty Location header should not panic.
#[tokio::test]
async fn redirect_empty_location_header() {
    let (addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(302)
                .header("Location", "")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let result = client.get(&format!("http://{addr}/")).unwrap().send().await;

    // Should either return an error or redirect to the same URL
    // (empty string resolves to the base URI per RFC 3986).
    // Must NOT panic.
    match result {
        Ok(resp) => {
            // If it succeeded, it should not be an infinite loop
            // (the test would have timed out).
            assert!(resp.status().is_success() || resp.status().is_redirection());
        }
        Err(_) => {
            // Error is also acceptable
        }
    }
}

// BUG: Custom redirect policy with RedirectAction::Stop should return
// the redirect response (not error), even with a Custom policy.
#[tokio::test]
async fn redirect_custom_policy_stop_returns_response() {
    let (addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(301)
                .header("Location", "/target")
                .body(Full::new(Bytes::from("redirect body")))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .redirect_policy(aioduct::RedirectPolicy::custom(
            |_current, _next, _status, _method| aioduct::RedirectAction::Stop,
        ))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        301,
        "Stop policy should return redirect response"
    );
    assert!(
        resp.headers().get("location").is_some(),
        "Stop policy should preserve Location header"
    );
}

// HSTS upgrades redirect target URIs (not just the initial URI).
// execute_machine.rs and the redirect loop tail both call maybe_upgrade_hsts().
#[tokio::test]
async fn redirect_target_is_hsts_upgraded() {
    let hsts_store = aioduct::hsts::HstsStore::new();
    let mut sts_headers = http::HeaderMap::new();
    sts_headers.insert("strict-transport-security", "max-age=3600".parse().unwrap());
    hsts_store.store_from_response("localhost", &sts_headers);

    let (plain_addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("plain-http"))))
    })
    .await;

    let (redirect_addr, _) = h1_server_with(move |_req| {
        let target = format!("http://localhost:{}/final", plain_addr.port());
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("Location", target)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .system_hsts(hsts_store)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    // The redirect target http://localhost:{port}/final should be HSTS-upgraded
    // to https://localhost:{port}/final. Since the target is a plain HTTP server,
    // a TLS handshake will fail — proving the upgrade happened. Without the fix,
    // the client would follow the redirect as plain HTTP and get "plain-http".
    let result = client
        .get(&format!("http://{redirect_addr}/start"))
        .unwrap()
        .send()
        .await;

    assert!(
        result.is_err(),
        "should fail: redirect target was HSTS-upgraded to HTTPS but server is plain HTTP"
    );
}
// 308 redirect with a buffered multipart POST should preserve the method and
// replay the multipart body on the final hop.
#[tokio::test]
async fn redirect_308_preserves_multipart_post_body() {
    let (addr, _) = h1_server_with(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/upload" {
            let resp = Response::builder()
                .status(308)
                .header("Location", "/final")
                .body(Full::new(Bytes::new()))
                .unwrap();
            Ok::<_, Infallible>(resp)
        } else {
            let method = req.method().to_string();
            let content_type = req
                .headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap_or("").to_string())
                .unwrap_or_default();
            let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
            Ok(Response::new(Full::new(Bytes::from(format!(
                "method={method} ct={content_type} len={}",
                body_bytes.len()
            )))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let form = aioduct::Multipart::new()
        .text("field1", "value1")
        .text("field2", "value2");

    let resp = client
        .post(&format!("http://{addr}/upload"))
        .unwrap()
        .multipart(form)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("method=POST"),
        "308 should preserve POST method for multipart, got: {body}"
    );
    assert!(
        body.contains("ct=multipart/form-data"),
        "308 should preserve multipart Content-Type, got: {body}"
    );
    // A non-empty multipart body with two text fields should be > 0 bytes.
    assert!(
        !body.contains("len=0"),
        "308 should replay the multipart body, got: {body}"
    );
}
