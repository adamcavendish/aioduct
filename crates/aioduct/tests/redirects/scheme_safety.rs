use aioduct::{HttpClient, RequestBuilderExt};
use http::StatusCode;

use super::multi_runtime::redirect;

aioduct_test_support::native_client_tests!(
    rejects_data_location,
    rejects_javascript_location,
    rejects_ftp_location,
);

async fn rejects_location(client: impl HttpClient, location: &str) {
    let origin = redirect(StatusCode::FOUND, location.to_owned());
    let result = client
        .get(&format!("http://{}/", origin.addr))
        .unwrap()
        .send()
        .await;
    let Err(error) = result else {
        panic!("followed {location}")
    };
    assert!(
        error.is_redirect(),
        "unexpected error for {location}: {error:?}"
    );
}

async fn rejects_data_location(client: impl HttpClient) {
    rejects_location(client, "data:text/html,<h1>pwned</h1>").await;
}

async fn rejects_javascript_location(client: impl HttpClient) {
    rejects_location(client, "javascript:alert(1)").await;
}

async fn rejects_ftp_location(client: impl HttpClient) {
    rejects_location(client, "ftp://127.0.0.1:1/path").await;
}
