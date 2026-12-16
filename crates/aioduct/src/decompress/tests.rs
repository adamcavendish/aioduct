use super::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]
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

#[cfg(feature = "gzip")]
#[test]
fn accept_encoding_includes_gzip() {
    let ae = AcceptEncoding::default();
    assert!(ae.gzip);
    let hv = ae.header_value().unwrap();
    let val = hv.to_str().unwrap();
    assert!(val.contains("gzip"));
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_gzip_round_trip() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = result_body.collect().await.unwrap().to_bytes();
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

#[cfg(all(feature = "deflate", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_deflate_round_trip() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"hello deflate");
}

#[cfg(all(feature = "brotli", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_brotli_round_trip() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"hello brotli");
}

#[cfg(all(feature = "zstd", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_zstd_round_trip() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"hello zstd");
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_empty_gzip_body() {
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = http_body_util::Empty::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert!(collected.is_empty());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn maybe_decompress_unknown_encoding_passthrough() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "identity".parse().unwrap());

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from("raw"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(headers.contains_key(CONTENT_ENCODING));
    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"raw");
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_gzip_disabled_passthrough() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let raw = b"not actually gzip";
    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(&raw[..]))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding {
        gzip: false,
        ..AcceptEncoding::default()
    };
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(headers.contains_key(CONTENT_ENCODING));
    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], raw);
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_gzip_finish_with_no_remaining() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(collected.len(), 65536);
    assert!(collected.iter().all(|&b| b == b'A'));
}

#[cfg(all(feature = "deflate", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_corrupt_deflate_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "deflate".parse().unwrap());

    let body: BoxBodySend =
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {})
            .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let result = result_body.collect().await;
    assert!(
        result.is_err(),
        "corrupt deflate data should produce an error"
    );
}

#[cfg(all(feature = "brotli", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_corrupt_brotli_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "br".parse().unwrap());

    let body: BoxBodySend =
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {})
            .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let result = result_body.collect().await;
    assert!(
        result.is_err(),
        "corrupt brotli data should produce an error"
    );
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_body_with_trailers_frame() {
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

    let body: BoxBodySend = TrailersBody {
        state: 0,
        data: Bytes::from(compressed),
    }
    .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"with trailers");
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_upstream_body_error() {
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
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "simulated upstream error"),
                ))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend = ErrorBody { errored: false }.boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let result = result_body.collect().await;
    assert!(result.is_err(), "upstream body error should propagate");
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_multi_encoding_with_identity() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"multi-encoding");
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_corrupt_gzip_returns_error() {
    use bytes::Bytes;
    use http::header::CONTENT_ENCODING;
    use http_body_util::BodyExt;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

    let body: BoxBodySend =
        http_body_util::Full::new(Bytes::from(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
            .map_err(|never| match never {})
            .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    let result = result_body.collect().await;
    assert!(result.is_err(), "corrupt gzip data should produce an error");
}

#[cfg(all(feature = "gzip", feature = "deflate", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_double_layer_deflate_then_gzip() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    assert!(!headers.contains_key(CONTENT_ENCODING));
    assert!(!headers.contains_key(CONTENT_LENGTH));

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], original);
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_partial_decode_preserves_remaining_header() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    // custom-enc should remain in the header
    let remaining = headers.get(CONTENT_ENCODING).unwrap().to_str().unwrap();
    assert_eq!(remaining, "custom-enc");

    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"partial test");
}

/// #135: Decompression should not return Poll::Pending + self-wake when
/// the decoder buffers data without producing output.
///
/// When the inner body yields data that the decoder buffers without output,
/// poll_frame should loop internally to pull more data rather than returning
/// Pending and relying on a self-wake.
#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn no_spurious_pending_on_buffered_decode() {
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body::Body;
    use http_body_util::BodyExt;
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
    let body: BoxBodySend = http_body_util::StreamBody::new(body)
        .map_err(|e| e)
        .boxed_unsync();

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

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn decompress_strips_content_length() {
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

    let body: BoxBodySend = http_body_util::Full::new(Bytes::from(compressed))
        .map_err(|never| match never {})
        .boxed_unsync();
    let ae = AcceptEncoding::default();
    let result_body = maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &ae);

    // Content-Length must be stripped because decompression changes the size
    assert!(
        !headers.contains_key(CONTENT_LENGTH),
        "Content-Length should be stripped after decompression"
    );

    // Verify the actual body content
    let collected = result_body.collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"content length must go");
}

#[test]
fn parse_content_encodings_normalizes_multiple_headers_and_skips_identity() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_ENCODING, " GZIP , identity ".parse().unwrap());
    headers.append(CONTENT_ENCODING, ", Zstd, ".parse().unwrap());

    assert_eq!(parse_content_encodings(&headers), vec!["gzip", "zstd"]);
}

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
        !err.to_string().is_empty(),
        "truncated zstd stream must return an error"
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

#[cfg(all(feature = "zstd", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_truncated_zstd_errors() {
    use http_body_util::BodyExt;

    let plain = b"AIODUCT-ZSTD-STREAM-".repeat(40);
    let encoded = zstd::encode_all(&plain[..], 1).unwrap();
    let truncated = Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, "zstd".parse().unwrap());
    let body: BoxBodySend = http_body_util::Full::new(truncated)
        .map_err(|never| match never {})
        .boxed_unsync();

    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());
    assert!(
        result_body.collect().await.is_err(),
        "truncated streaming zstd body must return an error"
    );
}

#[cfg(all(feature = "brotli", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_truncated_brotli_errors() {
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
    let body: BoxBodySend = http_body_util::Full::new(truncated)
        .map_err(|never| match never {})
        .boxed_unsync();

    let result_body =
        maybe_decompress::<crate::mode::SendMode>(&mut headers, body, &AcceptEncoding::default());
    assert!(
        result_body.collect().await.is_err(),
        "truncated streaming brotli body must return an error"
    );
}

#[cfg(all(feature = "gzip", feature = "tokio"))]
#[tokio::test]
async fn maybe_decompress_local_mode_gzip_round_trip() {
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
    let collected = result_body.collect().await.unwrap().to_bytes();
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
    assert_eq!(decoded_size_exceeded_limit(&err), Some(512));
}
