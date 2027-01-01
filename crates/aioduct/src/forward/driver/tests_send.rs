use std::time::Duration;

use http::header::HeaderValue;

use crate::client::HttpEngineSend;
use crate::pool::ProtocolHint;
use crate::runtime::fake::{FakeRuntime, NoopSendConnector};

use super::*;

fn test_client() -> HttpEngineSend<FakeRuntime, NoopSendConnector> {
    HttpEngineSend::new()
}

fn dummy_request(path: &str) -> http::Request<http_body_util::Empty<Bytes>> {
    http::Request::builder()
        .uri(path)
        .header(http::header::HOST, "downstream.test")
        .body(http_body_util::Empty::new())
        .unwrap()
}

#[test]
fn strip_prefix_sets_field() {
    let client = test_client();
    let req = dummy_request("/api/users");
    let builder = ForwardBuilder::new(&client, req).strip_prefix("/api");
    assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
}

#[test]
fn preserve_host_sets_flag() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).preserve_host();
    assert!(builder.preserve_host);
}

#[test]
fn timeout_sets_duration() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).timeout(Duration::from_secs(5));
    assert_eq!(builder.timeout, Some(Duration::from_secs(5)));
}

#[test]
fn phase_timeouts_set_fields() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req)
        .connect_timeout(Duration::from_secs(1))
        .first_byte_timeout(Duration::from_secs(2))
        .write_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(4));
    assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
    assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
    assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
    assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
}

#[test]
fn without_message_signature_clears_signing_flag() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).without_message_signature();
    assert!(!builder.sign_final_request);
}

#[test]
fn header_adds_to_extra_headers() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req)
        .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
    assert_eq!(builder.extra_headers.get("accept").unwrap(), "text/html");
}

#[test]
fn forward_header_adds_to_list() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).forward_header(http::header::AUTHORIZATION);
    assert_eq!(builder.forward_headers.len(), 1);
    assert_eq!(builder.forward_headers[0], http::header::AUTHORIZATION);
}

#[test]
fn remove_header_adds_to_list() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).remove_header(http::header::COOKIE);
    assert_eq!(builder.remove_headers.len(), 1);
    assert_eq!(builder.remove_headers[0], http::header::COOKIE);
}

#[test]
fn upstream_sets_uri() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).upstream("http://backend:8080");
    assert_eq!(
        builder.upstream.unwrap().to_string(),
        "http://backend:8080/"
    );
}

#[test]
fn h2c_sets_protocol_hint() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).h2c();
    assert_eq!(builder.protocol_hint, ProtocolHint::H2c);
}

#[test]
fn adaptive_h2c_sets_protocol_hint() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).adaptive_h2c();
    assert_eq!(builder.protocol_hint, ProtocolHint::AdaptiveH2c);
}

#[test]
fn upgrade_pushes_connection_and_upgrade_headers() {
    let client = test_client();
    let req = dummy_request("/ws");
    let builder = ForwardBuilder::new(&client, req).upgrade();
    assert!(builder.force_h1_upgrade);
    assert_eq!(builder.forward_headers.len(), 2);
    assert_eq!(builder.forward_headers[0], http::header::CONNECTION);
    assert_eq!(builder.forward_headers[1], http::header::UPGRADE);
}

#[test]
fn on_request_hook_is_set() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).on_request(|_parts| {});
    assert!(builder.on_request.is_some());
}

#[test]
fn on_response_hook_is_set() {
    let client = test_client();
    let req = dummy_request("/path");
    let builder = ForwardBuilder::new(&client, req).on_response(|_resp| {});
    assert!(builder.on_response.is_some());
}

#[test]
fn chained_builder() {
    let client = test_client();
    let req = dummy_request("/api/users?page=1");
    let builder = ForwardBuilder::new(&client, req)
        .upstream("http://backend:8080")
        .strip_prefix("/api")
        .preserve_host()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(1))
        .first_byte_timeout(Duration::from_secs(2))
        .write_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(4))
        .without_message_signature()
        .h2c()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
        .forward_header(http::header::AUTHORIZATION)
        .remove_header(http::header::COOKIE);

    assert!(builder.upstream.is_some());
    assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
    assert!(builder.preserve_host);
    assert_eq!(builder.timeout, Some(Duration::from_secs(30)));
    assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
    assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
    assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
    assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
    assert!(!builder.sign_final_request);
    assert_eq!(builder.protocol_hint, ProtocolHint::H2c);
    assert_eq!(builder.extra_headers.len(), 1);
    assert_eq!(builder.forward_headers.len(), 1);
    assert_eq!(builder.remove_headers.len(), 1);
}

#[test]
fn send_without_upstream_returns_error() {
    let client = test_client();
    let req = dummy_request("/path");
    let result = crate::runtime::fake::block_on(ForwardBuilder::new(&client, req).send());
    assert!(result.is_err());
    match result.unwrap_err() {
        AioductError::InvalidUrl(msg) => assert!(msg.contains("no upstream")),
        other => panic!("expected InvalidUrl, got: {other:?}"),
    }
}

#[test]
fn send_with_upstream_no_authority_returns_error() {
    let client = test_client();
    let req = dummy_request("/path");
    let result = crate::runtime::fake::block_on(
        ForwardBuilder::new(&client, req)
            .upstream("/just-a-path")
            .send(),
    );
    match result.unwrap_err() {
        AioductError::InvalidUrl(msg) => assert!(msg.contains("upstream has no authority")),
        other => panic!("expected InvalidUrl, got: {other:?}"),
    }
}

#[test]
fn send_with_invalid_upstream_returns_recorded_error() {
    let client = test_client();
    let req = dummy_request("/path");
    let result = crate::runtime::fake::block_on(
        ForwardBuilder::new(&client, req)
            .upstream("http://bad host")
            .send(),
    );
    match result.unwrap_err() {
        AioductError::InvalidUrl(msg) => assert!(msg.contains("invalid forward upstream")),
        other => panic!("expected InvalidUrl, got: {other:?}"),
    }
}

#[test]
fn debug_formats_forward_builder_without_header_values() {
    let client = test_client();
    let req = http::Request::builder()
        .uri("/secret-path")
        .header(http::header::AUTHORIZATION, "Bearer super-secret-token")
        .body(http_body_util::Full::new(Bytes::new()))
        .unwrap();
    let builder = ForwardBuilder::new(&client, req).upstream("http://127.0.0.1:8080");
    let rendered = format!("{builder:?}");
    assert!(rendered.contains("ForwardBuilder"), "{rendered}");
    assert!(rendered.contains("/secret-path"), "{rendered}");
    assert!(!rendered.contains("super-secret-token"), "{rendered}");
}
