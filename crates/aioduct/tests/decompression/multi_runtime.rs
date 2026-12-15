use std::io::Write;
use std::sync::{Arc, Mutex};

#[cfg(feature = "gzip")]
use aioduct::Netrc;
use aioduct::{HttpClient, RequestBuilderExt, ResponseExt};
use aioduct_test_server::h1::H1Server;
#[cfg(feature = "gzip")]
use base64::engine::{Engine, general_purpose::STANDARD};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
#[cfg(feature = "deflate")]
use flate2::write::ZlibEncoder;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, HeaderValue};
#[cfg(feature = "gzip")]
use http::header::{AUTHORIZATION, LOCATION};
use http::{Response, StatusCode};
use http_body_util::Full;

fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

#[cfg(feature = "deflate")]
fn deflate_compress(input: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

#[cfg(feature = "brotli")]
fn brotli_compress(input: &[u8]) -> Vec<u8> {
    let mut compressed = Vec::new();
    let mut encoder = brotli::CompressorWriter::new(&mut compressed, 4096, 6, 22);
    encoder.write_all(input).unwrap();
    drop(encoder);
    compressed
}

#[cfg(feature = "zstd")]
fn zstd_compress(input: &[u8]) -> Vec<u8> {
    zstd::encode_all(input, 3).unwrap()
}

struct EncodedFixture {
    server: H1Server,
    accept_encoding: Arc<Mutex<Option<String>>>,
}

impl EncodedFixture {
    fn spawn(content_encoding: &'static str, body: Vec<u8>) -> Self {
        let accept_encoding = Arc::new(Mutex::new(None));
        let recorded = accept_encoding.clone();
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
            let body = body.clone();
            async move {
                *recorded.lock().unwrap() = req
                    .headers()
                    .get(ACCEPT_ENCODING)
                    .map(|value| value.to_str().unwrap().to_owned());
                Ok(Response::builder()
                    .header(CONTENT_ENCODING, content_encoding)
                    .header(CONTENT_LENGTH, body.len().to_string())
                    .body(Full::new(Bytes::from(body)))
                    .unwrap())
            }
        });
        Self {
            server,
            accept_encoding,
        }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.server.addr)
    }

    fn last_accept_encoding(&self) -> Option<String> {
        self.accept_encoding.lock().unwrap().clone()
    }
}

fn spawn_echo_accept_encoding_server() -> H1Server {
    H1Server::spawn(|req| async move {
        let accept = req
            .headers()
            .get(ACCEPT_ENCODING)
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok(Response::new(Full::new(Bytes::from(accept))))
    })
}

async fn identity_passthrough(client: impl HttpClient) {
    let fixture = EncodedFixture::spawn("identity", b"identity payload".to_vec());
    let response = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "identity payload");
}

async fn custom_accept_encoding_preserved(client: impl HttpClient) {
    let server = spawn_echo_accept_encoding_server();
    let response = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .header(ACCEPT_ENCODING, HeaderValue::from_static("identity"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "identity");
}

async fn per_request_no_decompression_passthrough(client: impl HttpClient) {
    let compressed = gzip_compress(b"raw per-request gzip");
    let fixture = EncodedFixture::spawn("gzip", compressed.clone());
    let response = client
        .get(&fixture.url())
        .unwrap()
        .no_decompression()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static("gzip"))
    );
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        compressed.as_slice()
    );
    assert_eq!(fixture.last_accept_encoding(), None);
}

async fn assert_client_no_decompression_passthrough(client: impl HttpClient) {
    let compressed = gzip_compress(b"raw client-level gzip");
    let fixture = EncodedFixture::spawn("gzip", compressed.clone());
    let response = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static("gzip"))
    );
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        compressed.as_slice()
    );
    assert_eq!(fixture.last_accept_encoding(), None);
}

#[cfg(any(
    feature = "gzip",
    feature = "brotli",
    feature = "zstd",
    feature = "deflate"
))]
async fn assert_decompressed_response(
    client: impl HttpClient,
    encoding: &'static str,
    compressed: Vec<u8>,
    expected_plaintext: &str,
) {
    let fixture = EncodedFixture::spawn(encoding, compressed);
    let response = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response.headers().contains_key(CONTENT_ENCODING),
        "Content-Encoding should be stripped after decompression"
    );
    assert!(
        !response.headers().contains_key(CONTENT_LENGTH),
        "Content-Length should be stripped after decompression"
    );
    assert_eq!(response.text().await.unwrap(), expected_plaintext);
}

#[cfg(any(
    feature = "gzip",
    feature = "brotli",
    feature = "zstd",
    feature = "deflate"
))]
async fn assert_accept_encoding_advertises(client: impl HttpClient, expected_token: &str) {
    let server = spawn_echo_accept_encoding_server();
    let response = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let header = response.text().await.unwrap();
    assert!(
        header
            .split(',')
            .map(str::trim)
            .any(|token| token.eq_ignore_ascii_case(expected_token)),
        "Accept-Encoding should advertise `{expected_token}`, got `{header}`"
    );
}

#[cfg(any(
    feature = "gzip",
    feature = "brotli",
    feature = "zstd",
    feature = "deflate"
))]
async fn assert_malformed_body_errors(client: impl HttpClient, encoding: &'static str) {
    let fixture = EncodedFixture::spawn(encoding, b"not valid compressed bytes".to_vec());
    let response = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response.text().await;
    assert!(
        result.is_err(),
        "malformed `{encoding}` response must fail decompression, got {:?}",
        result.ok()
    );
}

#[cfg(feature = "gzip")]
async fn gzip_decompresses_response_and_strips_headers(client: impl HttpClient) {
    let payload = "hello gzip multi-runtime contract";
    let compressed = gzip_compress(payload.as_bytes());
    assert_decompressed_response(client, "gzip", compressed, payload).await;
}

#[cfg(feature = "gzip")]
async fn gzip_advertises_in_accept_encoding(client: impl HttpClient) {
    assert_accept_encoding_advertises(client, "gzip").await;
}

#[cfg(feature = "gzip")]
async fn gzip_no_decompression_passthrough(client: impl HttpClient) {
    let payload = "decoded gzip payload";
    let compressed = gzip_compress(payload.as_bytes());
    let fixture = EncodedFixture::spawn("gzip", compressed.clone());

    let decoded = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(decoded.status(), StatusCode::OK);
    assert!(!decoded.headers().contains_key(CONTENT_ENCODING));
    assert_eq!(decoded.text().await.unwrap(), payload);
    assert!(
        fixture
            .last_accept_encoding()
            .as_deref()
            .is_some_and(|header| header.contains("gzip"))
    );

    let raw = client
        .get(&fixture.url())
        .unwrap()
        .no_decompression()
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status(), StatusCode::OK);
    assert_eq!(
        raw.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static("gzip"))
    );
    assert_eq!(raw.bytes().await.unwrap().as_ref(), compressed.as_slice());
    assert_eq!(fixture.last_accept_encoding(), None);
}

#[cfg(feature = "gzip")]
async fn gzip_malformed_body_returns_error(client: impl HttpClient) {
    assert_malformed_body_errors(client, "gzip").await;
}

#[cfg(feature = "gzip")]
async fn gzip_head_empty_body_succeeds(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        assert_eq!(req.method(), http::Method::HEAD);
        Ok(Response::builder()
            .header(CONTENT_ENCODING, "gzip")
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
    assert!(response.bytes().await.unwrap().is_empty());
}

#[cfg(feature = "gzip")]
async fn assert_gzip_max_decoded_size_rejected(client: impl HttpClient) {
    let oversized = vec![b'a'; 64 * 1024];
    let compressed = gzip_compress(&oversized);
    let fixture = EncodedFixture::spawn("gzip", compressed);
    let response = client.get(&fixture.url()).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let error = response
        .bytes()
        .await
        .expect_err("decompressed body exceeding max_decoded_size must fail");
    assert!(
        error.to_string().contains("exceeds max size"),
        "expected max_decoded_size error, got: {error}"
    );
}

#[cfg(feature = "gzip")]
struct RedirectGzipFixture {
    server: H1Server,
    compressed: Vec<u8>,
    accept_encodings: Arc<Mutex<Vec<Option<HeaderValue>>>>,
    netrc: Netrc,
}

#[cfg(feature = "gzip")]
impl RedirectGzipFixture {
    fn spawn() -> Self {
        let password = aioduct_test_support::random_password();
        let expected_auth = format!("Basic {}", STANDARD.encode(format!("user:{password}")));
        let netrc = Netrc::parse(&format!("machine 127.0.0.1 login user password {password}"));
        let compressed = gzip_compress(b"decoded redirect payload");
        let server_compressed = compressed.clone();
        let accept_encodings = Arc::new(Mutex::new(Vec::new()));
        let capture = accept_encodings.clone();

        let server = H1Server::spawn(move |request| {
            let compressed = server_compressed.clone();
            let capture = capture.clone();
            let expected_auth = expected_auth.clone();
            async move {
                assert_eq!(
                    request
                        .headers()
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some(expected_auth.as_str())
                );
                capture
                    .lock()
                    .unwrap()
                    .push(request.headers().get(ACCEPT_ENCODING).cloned());
                Ok(if request.uri().path() == "/start" {
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header(LOCATION, "/final")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                } else {
                    Response::builder()
                        .header(CONTENT_ENCODING, "gzip")
                        .header(CONTENT_LENGTH, compressed.len().to_string())
                        .body(Full::new(Bytes::from(compressed)))
                        .unwrap()
                })
            }
        });

        Self {
            server,
            compressed,
            accept_encodings,
            netrc,
        }
    }

    fn start_url(&self) -> String {
        format!("http://{}/start", self.server.addr)
    }

    fn assert_accept_encodings(&self) {
        let accepts = self.accept_encodings.lock().unwrap();
        assert_eq!(accepts.len(), 6);
        assert!(accepts[..2].iter().all(Option::is_none));
        assert!(accepts[2..4].iter().all(|value| {
            value
                .as_ref()
                .unwrap()
                .to_str()
                .unwrap()
                .split(',')
                .any(|coding| coding.trim() == "gzip")
        }));
        assert!(
            accepts[4..]
                .iter()
                .all(|value| value.as_ref().unwrap() == "gzip")
        );
    }
}

#[cfg(feature = "brotli")]
async fn brotli_decompresses_response_and_strips_headers(client: impl HttpClient) {
    let payload = "hello brotli multi-runtime contract payload";
    let compressed = brotli_compress(payload.as_bytes());
    assert_decompressed_response(client, "br", compressed, payload).await;
}

#[cfg(feature = "brotli")]
async fn brotli_advertises_in_accept_encoding(client: impl HttpClient) {
    assert_accept_encoding_advertises(client, "br").await;
}

#[cfg(feature = "brotli")]
async fn brotli_malformed_body_returns_error(client: impl HttpClient) {
    assert_malformed_body_errors(client, "br").await;
}

#[cfg(feature = "zstd")]
async fn zstd_decompresses_response_and_strips_headers(client: impl HttpClient) {
    let payload = "hello zstd multi-runtime contract payload";
    let compressed = zstd_compress(payload.as_bytes());
    assert_decompressed_response(client, "zstd", compressed, payload).await;
}

#[cfg(feature = "zstd")]
async fn zstd_advertises_in_accept_encoding(client: impl HttpClient) {
    assert_accept_encoding_advertises(client, "zstd").await;
}

#[cfg(feature = "zstd")]
async fn zstd_malformed_body_returns_error(client: impl HttpClient) {
    assert_malformed_body_errors(client, "zstd").await;
}

#[cfg(feature = "deflate")]
async fn deflate_decompresses_response_and_strips_headers(client: impl HttpClient) {
    let payload = "hello deflate multi-runtime contract payload";
    let compressed = deflate_compress(payload.as_bytes());
    assert_decompressed_response(client, "deflate", compressed, payload).await;
}

#[cfg(feature = "deflate")]
async fn deflate_advertises_in_accept_encoding(client: impl HttpClient) {
    assert_accept_encoding_advertises(client, "deflate").await;
}

#[cfg(feature = "deflate")]
async fn deflate_malformed_body_returns_error(client: impl HttpClient) {
    assert_malformed_body_errors(client, "deflate").await;
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! decompression_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::RuntimeCompletion as _;

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    identity_passthrough,
                    custom_accept_encoding_preserved,
                    per_request_no_decompression_passthrough,
                );

                #[test]
                fn client_no_decompression_passthrough() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder()
                            .no_decompression()
                            .build()
                            .unwrap();
                        super::super::super::assert_client_no_decompression_passthrough(client)
                            .await;
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "gzip")]
            mod gzip {
                use aioduct::RuntimeCompletion as _;

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    gzip_decompresses_response_and_strips_headers,
                    gzip_advertises_in_accept_encoding,
                    gzip_no_decompression_passthrough,
                    gzip_malformed_body_returns_error,
                    gzip_head_empty_body_succeeds,
                );

                #[test]
                fn max_decoded_size_rejects_oversized_body() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder()
                            .max_decoded_size(Some(1024))
                            .build()
                            .unwrap();
                        super::super::super::assert_gzip_max_decoded_size_rejected(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn netrc_and_no_decompression_survive_redirects() {
                    let fixture = super::super::super::RedirectGzipFixture::spawn();
                    let url = fixture.start_url();

                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder()
                            .netrc(fixture.netrc.clone())
                            .build()
                            .unwrap();

                        let raw = client
                            .get(&url)
                            .unwrap()
                            .no_decompression()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(
                            raw.headers().get(http::header::CONTENT_ENCODING),
                            Some(&http::header::HeaderValue::from_static("gzip"))
                        );
                        assert_eq!(
                            raw.headers().get(http::header::CONTENT_LENGTH).unwrap(),
                            &fixture.compressed.len().to_string()
                        );
                        assert_eq!(raw.bytes().await.unwrap().as_ref(), fixture.compressed.as_slice());

                        let decoded = client.get(&url).unwrap().send().await.unwrap();
                        assert!(!decoded.headers().contains_key(http::header::CONTENT_ENCODING));
                        assert_eq!(decoded.text().await.unwrap(), "decoded redirect payload");

                        let explicit_raw = client
                            .get(&url)
                            .unwrap()
                            .header_str("accept-encoding", "gzip")
                            .unwrap()
                            .no_decompression()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(
                            explicit_raw.bytes().await.unwrap().as_ref(),
                            fixture.compressed.as_slice()
                        );
                    })
                    .unwrap();

                    fixture.assert_accept_encodings();
                }
            }

            #[cfg(feature = "brotli")]
            mod brotli {
                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    brotli_decompresses_response_and_strips_headers,
                    brotli_advertises_in_accept_encoding,
                    brotli_malformed_body_returns_error,
                );
            }

            #[cfg(feature = "zstd")]
            mod zstd {
                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    zstd_decompresses_response_and_strips_headers,
                    zstd_advertises_in_accept_encoding,
                    zstd_malformed_body_returns_error,
                );
            }

            #[cfg(feature = "deflate")]
            mod deflate {
                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    deflate_decompresses_response_and_strips_headers,
                    deflate_advertises_in_accept_encoding,
                    deflate_malformed_body_returns_error,
                );
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    decompression_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    decompression_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    decompression_contract!(compio, CompioRuntime, CompioClient);
}
