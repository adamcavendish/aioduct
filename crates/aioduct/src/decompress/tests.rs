use super::*;
#[cfg(not(target_arch = "wasm32"))]
use crate::body::BoxBodySend;
use http::HeaderMap;
use http::header::ACCEPT_ENCODING;

#[test]
fn accept_encoding_none_is_empty() {
    let ae = AcceptEncoding::none();
    assert!(ae.is_empty());
    assert!(ae.header_value().is_none());
}

#[test]
fn set_accept_encoding_adds_header() {
    let mut headers = HeaderMap::new();
    let ae = AcceptEncoding::default();
    set_accept_encoding(&mut headers, &ae);
    if !ae.is_empty() {
        assert!(headers.contains_key(ACCEPT_ENCODING));
    }
}

//= references/rfc/rfc9110.txt#section-12.5.3
//= type=test
//# An "identity" token is used as a synonym for "no encoding" in order
//# to communicate when no encoding is preferred.
#[test]
fn set_accept_encoding_does_not_overwrite_existing() {
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT_ENCODING, "identity".parse().unwrap());
    set_accept_encoding(&mut headers, &AcceptEncoding::default());
    assert_eq!(headers.get(ACCEPT_ENCODING).unwrap(), "identity");
}

#[test]
fn set_accept_encoding_noop_for_none() {
    let mut headers = HeaderMap::new();
    set_accept_encoding(&mut headers, &AcceptEncoding::none());
    assert!(!headers.contains_key(ACCEPT_ENCODING));
}

//= references/rfc/rfc9110.txt#section-12.5.3
//= type=test
//# When sent by a user agent in a request, Accept-Encoding indicates the
//# content codings acceptable in a response.
//
//= references/rfc/rfc9110.txt#section-5.6.1.1
//= type=test
//# In any production that uses the list construct, a sender MUST NOT
//# generate empty list elements.
#[cfg(feature = "gzip")]
#[test]
fn accept_encoding_includes_gzip() {
    let ae = AcceptEncoding::default();
    assert!(ae.gzip);
    let hv = ae.header_value().unwrap();
    let val = hv.to_str().unwrap();
    assert!(val.contains("gzip"));
    assert!(
        val.split(',').all(|item| !item.trim().is_empty()),
        "Accept-Encoding must not emit empty list elements: {val:?}"
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_gzip_round_trip() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"hello gzip").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"hello gzip");
}

#[test]
fn accept_encoding_clone() {
    let ae = AcceptEncoding::default();
    let ae2 = ae.clone();
    assert_eq!(ae.is_empty(), ae2.is_empty());
}

#[test]
fn accept_encoding_debug() {
    let ae = AcceptEncoding::default();
    let dbg = format!("{ae:?}");
    assert!(dbg.contains("AcceptEncoding"));
}

//= references/rfc/rfc9110.txt#section-8.4.1.2
//= type=test
//# The "deflate" coding is a "zlib" data format [RFC1950] containing a
//# "deflate" compressed data stream [RFC1951] that uses a combination of
//# the Lempel-Ziv (LZ77) compression algorithm and Huffman coding.
#[cfg(all(feature = "deflate", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_deflate_round_trip() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"hello deflate").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "deflate".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"hello deflate");
}

#[cfg(all(feature = "brotli", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_brotli_round_trip() {
    use bytes::Bytes;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut compressed = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut compressed, 4096, 1, 22);
        encoder.write_all(b"hello brotli").unwrap();
    }

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "br".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"hello brotli");
}

#[cfg(all(feature = "zstd", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_zstd_round_trip() {
    use bytes::Bytes;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;

    let data = b"hello zstd";
    let compressed = zstd::encode_all(&data[..], 1).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "zstd".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"hello zstd");
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_empty_gzip_body() {
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend =
        crate::body::box_send_body(http_body_util::Empty::new().map_err(|never| match never {}));
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert!(collected.is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn maybe_decompress_unknown_encoding_passthrough() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "identity".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from("raw")).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(headers.contains_key(CONTENT_ENCODING));
    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"raw");
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_gzip_disabled_passthrough() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let raw = b"not actually gzip";
    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(&raw[..])).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding {
        gzip: false,
        ..AcceptEncoding::default()
    };
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(headers.contains_key(CONTENT_ENCODING));
    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], raw);
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_gzip_finish_with_no_remaining() {
    // Test the path where decoder.finish() returns an empty Vec (line 309)
    // This happens when all decompressed output was already flushed during
    // intermediate write_chunk + take_output calls.
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;
    use std::io::Write;

    // Create a large enough payload that gzip will flush during streaming
    let data = "A".repeat(65536);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(collected.len(), 65536);
    assert!(collected.iter().all(|&b| b == b'A'));
}

#[cfg(all(feature = "deflate", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_corrupt_deflate_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "deflate".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let err = crate::runtime::fake::block_on(result_body.collect()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Decompress {
                    encoding: crate::DecompressEncoding::Deflate,
                    ..
                },
                ..
            }
        ),
        "corrupt deflate data should produce BodyDecode(Deflate), got {err:?}"
    );
}

#[cfg(all(feature = "brotli", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_corrupt_brotli_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "br".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let err = crate::runtime::fake::block_on(result_body.collect()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Decompress {
                    encoding: crate::DecompressEncoding::Brotli,
                    ..
                },
                ..
            }
        ),
        "corrupt brotli data should produce BodyDecode(Brotli), got {err:?}"
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_body_with_trailers_frame() {
    // Test the path where a frame is NOT data (e.g., trailers frame)
    // This should hit line 290-291 (cx.waker().wake_by_ref() + Pending)
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;
    use std::io::Write;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    // A custom body that yields a data frame, then a trailers frame, then ends
    struct TrailersBody {
        state: u8,
        data: Bytes,
    }

    impl http_body::Body for TrailersBody {
        type Data = Bytes;
        type Error = crate::error::AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            match self.state {
                0 => {
                    self.state = 1;
                    let data = self.data.clone();
                    Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
                }
                1 => {
                    self.state = 2;
                    // Emit a trailers frame
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("x-checksum", "abc123".parse().unwrap());
                    Poll::Ready(Some(Ok(hyper::body::Frame::trailers(trailers))))
                }
                _ => Poll::Ready(None),
            }
        }
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"with trailers").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(TrailersBody {
        state: 0,
        data: Bytes::from(compressed),
    });
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"with trailers");
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_upstream_body_error() {
    // Test the path where the upstream body returns an error (lines 294-296)
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct ErrorBody {
        errored: bool,
    }

    impl http_body::Body for ErrorBody {
        type Data = Bytes;
        type Error = crate::error::AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            if !self.errored {
                self.errored = true;
                Poll::Ready(Some(Err(crate::error::AioductError::Io(
                    crate::error::IoError::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated upstream error",
                    ),
                ))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(ErrorBody { errored: false });
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let result = crate::runtime::fake::block_on(result_body.collect());
    assert!(result.is_err(), "upstream body error should propagate");
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_multi_encoding_with_identity() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"multi-encoding").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "identity, gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"multi-encoding");
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_corrupt_gzip_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let err = crate::runtime::fake::block_on(result_body.collect()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Decompress {
                    encoding: crate::DecompressEncoding::Gzip,
                    ..
                },
                ..
            }
        ),
        "corrupt gzip data should produce BodyDecode(Gzip), got {err:?}"
    );
}

//= references/rfc/rfc9110.txt#section-8.4
//= type=test
//# If one or more encodings have been applied to a representation, the
//# sender that applied the encodings MUST generate a Content-Encoding
//# header field that lists the content codings in the order in which
//# they were applied.
//
//= references/rfc/rfc9110.txt#section-8.4
//= type=test
//# Unlike Transfer-Encoding (Section 6.1 of [HTTP/1.1]), the codings
//# listed in Content-Encoding are a characteristic of the
//# representation; the representation is defined in terms of the coded
//# form, and all other metadata about the representation is about the
//# coded form unless otherwise noted in the metadata definition.
#[cfg(all(feature = "gzip", feature = "deflate", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_double_layer_deflate_then_gzip() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;
    use std::io::Write;

    let original = b"double-compressed payload";

    // First compress with deflate, then gzip the result
    let mut deflate_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    deflate_enc.write_all(original).unwrap();
    let deflated = deflate_enc.finish().unwrap();

    let mut gzip_enc = GzEncoder::new(Vec::new(), Compression::fast());
    gzip_enc.write_all(&deflated).unwrap();
    let compressed = gzip_enc.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "deflate, gzip".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], original);
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_partial_decode_preserves_remaining_header() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;
    use std::io::Write;

    // Simulate: Content-Encoding: custom-enc, gzip
    // gzip is decoded but custom-enc is unknown — only gzip removed from header
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"partial test").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "custom-enc, gzip".parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    // custom-enc should remain in the header
    let remaining = headers.get(CONTENT_ENCODING).unwrap().to_str().unwrap();
    assert_eq!(remaining, "custom-enc");

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"partial test");
}

/// #135: Decompression should not return Poll::Pending + self-wake when
/// the decoder buffers data without producing output.
///
/// When the inner body yields data that the decoder buffers without output,
/// poll_frame should loop internally to pull more data rather than returning
/// Pending and relying on a self-wake.
#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn no_spurious_pending_on_buffered_decode() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body::Body;
    use std::io::Write;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(b"hello world! this is test data for decompression")
        .unwrap();
    let compressed = encoder.finish().unwrap();

    // Split into 1-byte chunks — early chunks (gzip header) won't produce output.
    let chunks: Vec<Bytes> = compressed.iter().map(|&b| Bytes::from(vec![b])).collect();
    let chunk_count = chunks.len();
    let chunks_iter = Arc::new(std::sync::Mutex::new(chunks.into_iter()));

    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_count2 = Arc::clone(&wake_count);

    let body = futures_util::stream::poll_fn(
        move |_cx| -> Poll<Option<Result<hyper::body::Frame<Bytes>, crate::error::AioductError>>> {
            match chunks_iter.lock().unwrap().next() {
                Some(chunk) => Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk)))),
                None => Poll::Ready(None),
            }
        },
    );
    let body: BoxBodySend = crate::body::box_send_body(http_body_util::StreamBody::new(body));

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    headers.insert(CONTENT_LENGTH, chunk_count.to_string().parse().unwrap());

    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    // Use a custom waker to count spurious wakes.
    let waker = {
        use std::task::{RawWaker, RawWakerVTable, Waker};
        let data = Arc::into_raw(Arc::clone(&wake_count2)) as *const ();
        unsafe fn clone_fn(data: *const ()) -> RawWaker {
            unsafe { Arc::increment_strong_count(data as *const AtomicUsize) };
            RawWaker::new(data, &VTABLE)
        }

        unsafe fn wake_fn(data: *const ()) {
            let arc = unsafe { Arc::from_raw(data as *const AtomicUsize) };
            arc.fetch_add(1, Ordering::SeqCst);
        }

        unsafe fn wake_by_ref_fn(data: *const ()) {
            unsafe { &*(data as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
        }

        unsafe fn drop_fn(data: *const ()) {
            unsafe { Arc::decrement_strong_count(data as *const AtomicUsize) };
        }

        static VTABLE: RawWakerVTable =
            RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);
        unsafe { Waker::from_raw(RawWaker::new(data, &VTABLE)) }
    };

    let mut cx = std::task::Context::from_waker(&waker);
    let mut body: Pin<Box<BoxBodySend>> = Box::pin(result_body);
    let mut output = Vec::new();
    let mut pending_count = 0usize;

    loop {
        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    output.extend_from_slice(&data[..]);
                }
            }
            Poll::Ready(Some(Err(e))) => panic!("unexpected error: {e}"),
            Poll::Ready(None) => break,
            Poll::Pending => {
                pending_count += 1;
                if pending_count > 1000 {
                    panic!("too many Pending returns — likely busy-spin bug");
                }
            }
        }
    }

    assert_eq!(output, b"hello world! this is test data for decompression");
    // With the fix: poll_frame should never return Pending because the inner
    // body always has data ready. It should loop internally until output is
    // produced or the inner body returns Pending/None.
    assert_eq!(
        pending_count, 0,
        "poll_frame returned Pending {pending_count} times — should loop internally when inner body has data"
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn decompress_strips_content_length() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"content length must go").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    headers.insert(
        CONTENT_LENGTH,
        compressed.len().to_string().parse().unwrap(),
    );

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    // Content-Length must be stripped because decompression changes the size
    assert!(
        !headers.contains_key(CONTENT_LENGTH),
        "Content-Length should be stripped after decompression"
    );

    // Verify the actual body content
    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"content length must go");
}

//= references/rfc/rfc9110.txt#section-5.6.1.2
//= type=test
//# Empty elements do not contribute to the count of elements present.  A
//# recipient MUST parse and ignore a reasonable number of empty list
//# elements: enough to handle common mistakes by senders that merge
//# values, but not so much that they could be used as a denial-of-
//# service mechanism.
//
//= references/rfc/rfc9110.txt#section-8.4
//= type=test
//# Note that the coding named "identity" is reserved
//# for its special role in Accept-Encoding and thus SHOULD NOT be
//# included.
//
//= references/rfc/rfc9110.txt#section-8.4.1
//= type=test
//# All content codings are case-insensitive and ought to be registered
//# within the "HTTP Content Coding Registry", as described in
//# Section 16.6
#[test]
fn parse_content_encodings_normalizes_multiple_headers_and_skips_identity() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_ENCODING, " GZIP , identity ".parse().unwrap());
    headers.append(CONTENT_ENCODING, ", Zstd, ".parse().unwrap());

    assert_eq!(parse_content_encodings(&headers), vec!["gzip", "zstd"]);
}

//= references/rfc/rfc9110.txt#section-8.4.1.3
//= type=test
//# The "gzip" coding is an LZ77 coding with a 32-bit Cyclic Redundancy
//# Check (CRC) that is commonly produced by the gzip file compression
//# program [RFC1952].  A recipient SHOULD consider "x-gzip" to be
//# equivalent to "gzip".
#[test]
fn parse_content_encodings_canonicalizes_x_gzip_to_gzip() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "X-GZip".parse().unwrap());

    assert_eq!(parse_content_encodings(&headers), vec!["gzip"]);
}

#[cfg(feature = "gzip")]
#[test]
fn decompress_bytes_gzip_round_trip() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = Bytes::from(encoder.finish().unwrap());

    let decoded =
        decompress_bytes(encoded, &["gzip".to_owned()], &AcceptEncoding::default()).unwrap();
    assert_eq!(decoded.as_ref(), plain.as_slice());
}

#[cfg(feature = "zstd")]
#[test]
fn decompress_bytes_zstd_round_trip() {
    let plain = b"AIODUCT-ZSTD-REPRO-".repeat(40);
    let encoded = Bytes::from(zstd::encode_all(&plain[..], 1).unwrap());

    let decoded =
        decompress_bytes(encoded, &["zstd".to_owned()], &AcceptEncoding::default()).unwrap();
    assert_eq!(decoded.as_ref(), plain.as_slice());
}

#[cfg(feature = "deflate")]
#[test]
fn decompress_bytes_deflate_round_trip() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    let plain = b"hello deflate bytes";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(plain).unwrap();
    let encoded = Bytes::from(encoder.finish().unwrap());

    let decoded =
        decompress_bytes(encoded, &["deflate".to_owned()], &AcceptEncoding::default()).unwrap();
    assert_eq!(decoded.as_ref(), plain);
}

#[cfg(feature = "brotli")]
#[test]
fn decompress_bytes_brotli_round_trip() {
    use std::io::Write;

    let plain = b"hello brotli bytes";
    let mut encoded = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut encoded, 4096, 1, 22);
        encoder.write_all(plain).unwrap();
    }

    let decoded = decompress_bytes(
        Bytes::from(encoded),
        &["br".to_owned()],
        &AcceptEncoding::default(),
    )
    .unwrap();
    assert_eq!(decoded.as_ref(), plain);
}

#[cfg(all(feature = "gzip", feature = "zstd"))]
#[test]
fn decompress_bytes_stacked_encodings() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"stacked gzip then zstd payload";
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(plain).unwrap();
    let gzipped = gz.finish().unwrap();
    let double_encoded = Bytes::from(zstd::encode_all(&gzipped[..], 1).unwrap());

    let decoded = decompress_bytes(
        double_encoded,
        &["gzip".to_owned(), "zstd".to_owned()],
        &AcceptEncoding::default(),
    )
    .unwrap();
    assert_eq!(decoded.as_ref(), plain);
}

#[cfg(feature = "gzip")]
#[test]
fn decompress_bytes_truncated_gzip_errors() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = encoder.finish().unwrap();
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let err =
        decompress_bytes(truncated, &["gzip".to_owned()], &AcceptEncoding::default()).unwrap_err();
    assert!(
        !err.to_string().is_empty(),
        "truncated gzip stream must return an error"
    );
}

#[cfg(feature = "gzip")]
#[test]
fn decompress_bytes_enforces_max_decoded_size() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = vec![b'A'; 4096];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = Bytes::from(encoder.finish().unwrap());

    let accept = AcceptEncoding {
        max_decoded_size: Some(128),
        ..AcceptEncoding::default()
    };
    let err = decompress_bytes(encoded, &["gzip".to_owned()], &accept).unwrap_err();
    assert!(
        err.to_string().contains("exceeds max size"),
        "expected max size error, got: {err}"
    );
}

#[test]
fn decompress_bytes_unknown_encoding_passthrough() {
    let raw = Bytes::from_static(b"opaque-bytes");
    let decoded = decompress_bytes(
        raw.clone(),
        &["custom".to_owned()],
        &AcceptEncoding::default(),
    )
    .unwrap();
    assert_eq!(decoded, raw);
}

#[cfg(feature = "zstd")]
#[test]
fn decompress_bytes_truncated_zstd_errors() {
    let plain = b"AIODUCT-ZSTD-PAYLOAD-".repeat(40);
    let encoded = zstd::encode_all(&plain[..], 1).unwrap();
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let err =
        decompress_bytes(truncated, &["zstd".to_owned()], &AcceptEncoding::default()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Decompress {
                    encoding: crate::DecompressEncoding::Zstd,
                    ..
                },
                ..
            }
        ),
        "truncated zstd stream must produce BodyDecode(Zstd), got {err:?}"
    );
}

#[cfg(feature = "brotli")]
#[test]
fn decompress_bytes_truncated_brotli_errors() {
    use std::io::Write;

    let plain = b"AIODUCT-BROTLI-PAYLOAD-".repeat(40);
    let mut encoded = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut encoded, 4096, 1, 22);
        encoder.write_all(&plain).unwrap();
    }
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let err =
        decompress_bytes(truncated, &["br".to_owned()], &AcceptEncoding::default()).unwrap_err();
    assert!(
        !err.to_string().is_empty(),
        "truncated brotli stream must return an error"
    );
}

#[cfg(all(feature = "zstd", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_truncated_zstd_errors() {
    use http_body_util::BodyExt;

    let plain = b"AIODUCT-ZSTD-STREAM-".repeat(40);
    let encoded = zstd::encode_all(&plain[..], 1).unwrap();
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "zstd".parse().unwrap());
    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(truncated).map_err(|never| match never {}),
    );

    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());
    let err = crate::runtime::fake::block_on(result_body.collect()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Decompress {
                    encoding: crate::DecompressEncoding::Zstd,
                    ..
                },
                ..
            }
        ),
        "truncated streaming zstd body must produce BodyDecode(Zstd), got {err:?}"
    );
}

#[cfg(all(feature = "brotli", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_truncated_brotli_errors() {
    use std::io::Write;

    use http_body_util::BodyExt;

    let plain = b"AIODUCT-BROTLI-STREAM-".repeat(40);
    let mut encoded = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut encoded, 4096, 1, 22);
        encoder.write_all(&plain).unwrap();
    }
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "br".parse().unwrap());
    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(truncated).map_err(|never| match never {}),
    );

    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());
    assert!(
        crate::runtime::fake::block_on(result_body.collect()).is_err(),
        "truncated streaming brotli body must return an error"
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_local_mode_gzip_round_trip() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http_body_util::BodyExt;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"local mode gzip body").unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    let body: crate::body::BoxBodyLocal = Box::pin(
        http_body_util::Full::new(Bytes::from(compressed)).map_err(|never| match never {}),
    );

    let result_body =
        maybe_decompress::<crate::mode::LocalMode>(&mut headers, body, &AcceptEncoding::default());
    assert!(!headers.contains_key(CONTENT_ENCODING));
    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(&collected[..], b"local mode gzip body");
}

#[test]
fn decompress_slice_returns_none_on_noop_paths() {
    let payload = b"already-raw-payload";

    assert_eq!(
        decompress_slice(b"", &["gzip".to_owned()], &AcceptEncoding::default()).unwrap(),
        None
    );
    assert_eq!(
        decompress_slice(payload, &[], &AcceptEncoding::default()).unwrap(),
        None
    );
    assert_eq!(
        decompress_slice(payload, &["gzip".to_owned()], &AcceptEncoding::none()).unwrap(),
        None
    );
    assert_eq!(
        decompress_slice(
            payload,
            &["x-custom".to_owned()],
            &AcceptEncoding::default()
        )
        .unwrap(),
        None
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn decoded_size_exceeded_limit_extracts_configured_cap() {
    let plain = vec![b'A'; 4096];
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &plain).unwrap();
    let encoded = encoder.finish().unwrap();

    let accept = AcceptEncoding::default().with_max_decoded_size(Some(512));
    let err = decompress_slice(&encoded, &["gzip".to_owned()], &accept).unwrap_err();
    assert!(matches!(
        err,
        AioductError::DecodedSizeExceeded { limit_bytes: 512 }
    ));
    assert_eq!(err.decoded_size_limit(), Some(512));
    let wrapped = err.with_url("https://example.com/archive.gz".parse().unwrap());
    assert_eq!(wrapped.decoded_size_limit(), Some(512));
}

#[test]
fn parse_content_encodings_trims_http_ows_only_and_ignores_comma_only() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_ENCODING, " , \t , ".parse().unwrap());
    headers.append(CONTENT_ENCODING, "\tGZIP\t,  identity  ".parse().unwrap());
    assert_eq!(parse_content_encodings(&headers), vec!["gzip"]);

    // Non-OWS UTF-8 whitespace (U+00A0 NBSP) is not HTTP OWS (RFC 9110 §5.6.3)
    // and must not be silently stripped to match "gzip".
    let mut nbsp_headers = HeaderMap::new();
    nbsp_headers.insert(
        CONTENT_ENCODING,
        http::HeaderValue::from_bytes("\u{00A0}gzip".as_bytes()).unwrap(),
    );
    assert_eq!(parse_content_encodings(&nbsp_headers), vec!["\u{00A0}gzip"]);
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_empty_data_frame_before_eof_succeeds() {
    use http_body_util::BodyExt;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct EmptyDataFrameBody {
        sent_empty: bool,
    }

    impl http_body::Body for EmptyDataFrameBody {
        type Data = Bytes;
        type Error = crate::error::AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            if !self.sent_empty {
                self.sent_empty = true;
                Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::new()))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    let body: BoxBodySend = crate::body::box_send_body(EmptyDataFrameBody { sent_empty: false });
    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());

    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert!(collected.is_empty());
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_flushes_all_data_before_trailers_and_fails_on_truncation() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http_body_util::BodyExt;
    use std::io::Write;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct DataThenTrailersBody {
        state: u8,
        data: Bytes,
    }

    impl http_body::Body for DataThenTrailersBody {
        type Data = Bytes;
        type Error = crate::error::AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            match self.state {
                0 => {
                    self.state = 1;
                    Poll::Ready(Some(Ok(hyper::body::Frame::data(self.data.clone()))))
                }
                1 => {
                    self.state = 2;
                    let mut trailers = HeaderMap::new();
                    trailers.insert("x-trailer", "done".parse().unwrap());
                    Poll::Ready(Some(Ok(hyper::body::Frame::trailers(trailers))))
                }
                _ => Poll::Ready(None),
            }
        }
    }

    crate::runtime::fake::block_on(async {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(b"payload before trailers").unwrap();
        let compressed = encoder.finish().unwrap();

        // Valid gzip + trailers: every data frame must precede the trailers frame.
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        let body: BoxBodySend = crate::body::box_send_body(DataThenTrailersBody {
            state: 0,
            data: Bytes::from(compressed.clone()),
        });
        let mut result_body = maybe_decompress::<crate::mode::SendMode>(
            &mut headers,
            body,
            &AcceptEncoding::default(),
        );
        let mut seen_trailers = false;
        let mut data_out = Vec::new();
        while let Some(frame) = result_body.frame().await {
            let frame = frame.unwrap();
            if let Ok(data) = frame.into_data() {
                assert!(
                    !seen_trailers,
                    "decompressed data frame must never arrive after trailers"
                );
                data_out.extend_from_slice(&data);
            } else {
                seen_trailers = true;
            }
        }
        assert!(seen_trailers);
        assert_eq!(data_out, b"payload before trailers");

        // Truncated gzip + trailers: decoder.finish() must error instead of emitting trailers.
        let mut trunc_headers = HeaderMap::new();
        trunc_headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        let trunc_body: BoxBodySend = crate::body::box_send_body(DataThenTrailersBody {
            state: 0,
            data: Bytes::copy_from_slice(&compressed[..compressed.len() / 2]),
        });
        let trunc_result = maybe_decompress::<crate::mode::SendMode>(
            &mut trunc_headers,
            trunc_body,
            &AcceptEncoding::default(),
        );
        let trunc_err = trunc_result.collect().await.unwrap_err();
        assert!(
            matches!(
                trunc_err,
                crate::AioductError::BodyDecode {
                    kind: crate::BodyDecodeKind::Decompress {
                        encoding: crate::DecompressEncoding::Gzip,
                        ..
                    },
                    ..
                }
            ),
            "truncated gzip stream followed by trailers must error with BodyDecode(Gzip), got {trunc_err:?}"
        );
    });
}

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
#[test]
fn nested_io_error_wrapping_decoded_size_exceeded_maps_to_typed_variant() {
    let nested = std::io::Error::other(std::io::Error::other(DecodedSizeExceeded {
        limit_bytes: 4096,
    }));
    assert_eq!(io_error_decoded_size_limit(&nested), Some(4096));
    assert_eq!(
        crate::AioductError::from(nested),
        crate::AioductError::DecodedSizeExceeded { limit_bytes: 4096 }
    );
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn maybe_decompress_unknown_outer_encoding_stops_without_decoding_inner_gzip() {
    use http::header::CONTENT_LENGTH;
    use http_body_util::BodyExt;

    // Outer coding is "custom" (applied after gzip): must NOT attempt to decode inner gzip.
    let raw = Bytes::from_static(b"opaque-custom-outer-bytes");
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip, custom".parse().unwrap());
    headers.insert(CONTENT_LENGTH, raw.len().to_string().parse().unwrap());

    let body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(raw.clone()).map_err(|never| match never {}),
    );
    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());

    assert_eq!(
        headers.get(CONTENT_ENCODING).unwrap().to_str().unwrap(),
        "gzip, custom"
    );
    assert_eq!(
        headers.get(CONTENT_LENGTH).unwrap().to_str().unwrap(),
        raw.len().to_string()
    );
    let collected = crate::runtime::fake::block_on(result_body.collect())
        .unwrap()
        .to_bytes();
    assert_eq!(collected, raw);
}
