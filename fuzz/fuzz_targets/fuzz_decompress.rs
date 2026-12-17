#![no_main]

use aioduct::__fuzz::decompress::{
    FuzzAcceptEncoding, FuzzDecompressError, decompress_slice, decompress_streaming_chunks,
    encode_brotli, encode_gzip, encode_zlib_deflate, encode_zstd, parse_content_encodings,
};
use arbitrary::Unstructured;
use bytes::Bytes;
use http::HeaderMap;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const MAX_FUZZ_DECODED_CAP: u64 = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_content_encoding_and_decode(data);
    fuzz_structured_roundtrip_and_limits(data);
});

fn fuzz_raw_content_encoding_and_decode(data: &[u8]) {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_bytes(data) {
        headers.append(CONTENT_ENCODING, val);
    }
    let parsed = parse_content_encodings(&headers);
    check_parsed_encodings(&parsed);

    let mut multi = HeaderMap::new();
    for line in data.split(|&b| b == b'\n').take(6) {
        if let Ok(val) = HeaderValue::from_bytes(line) {
            multi.append(CONTENT_ENCODING, val);
        }
    }
    check_parsed_encodings(&parse_content_encodings(&multi));

    let accept_all = FuzzAcceptEncoding {
        gzip: true,
        deflate: true,
        brotli: true,
        zstd: true,
        max_decoded_size: Some(MAX_FUZZ_DECODED_CAP),
    };
    assert!(!accept_all.is_empty());
    let _ = accept_all.header_value();
    let capped = accept_all.with_max_decoded_size(Some(1024));
    assert_eq!(capped.max_decoded_size, Some(1024));
    let tighter = capped.with_max_decoded_size(Some(4096));
    assert_eq!(tighter.max_decoded_size, Some(1024));

    if data.is_empty() {
        return;
    }

    // Feed raw bytes directly to each codec under strict decoded-size cap.
    let codec = match data[0] % 6 {
        0 => "gzip",
        1 => "x-gzip",
        2 => "deflate",
        3 => "br",
        4 => "zstd",
        _ => "gzip, br",
    };
    let payload = &data[1..];
    if payload.is_empty() {
        return;
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CONTENT_ENCODING, HeaderValue::from_static(codec));
    resp_headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&payload.len().to_string()).expect("decimal length"),
    );
    let encodings = parse_content_encodings(&resp_headers);

    let slice_res = decompress_slice(payload, &encodings, accept_all);
    if let Ok(Some(ref out)) = slice_res {
        assert!(
            out.len() as u64 <= MAX_FUZZ_DECODED_CAP,
            "decompress_slice exceeded max_decoded_size cap"
        );
    }

    let chunk_size = usize::from(data[0] >> 4).max(1);
    let chunks: Vec<Bytes> = payload
        .chunks(chunk_size)
        .map(Bytes::copy_from_slice)
        .collect();
    let stream_res = decompress_streaming_chunks(resp_headers, chunks, None, accept_all);
    match (&slice_res, &stream_res) {
        (Ok(Some(slice_out)), Ok(stream_out)) => {
            assert!(stream_out.data.len() as u64 <= MAX_FUZZ_DECODED_CAP);
            assert_eq!(
                slice_out, &stream_out.data,
                "slice and streaming decode diverged on codec={codec}"
            );
            assert!(
                !stream_out.headers.contains_key(CONTENT_LENGTH),
                "Content-Length must be stripped after decompression"
            );
            assert!(
                !stream_out.headers.contains_key(CONTENT_ENCODING),
                "fully decoded Content-Encoding must be removed"
            );
        }
        (Err(FuzzDecompressError::SizeExceeded(limit)), _)
        | (_, Err((_, FuzzDecompressError::SizeExceeded(limit)))) => {
            assert_eq!(*limit, MAX_FUZZ_DECODED_CAP);
        }
        _ => {}
    }
}

#[derive(Clone, Copy, Debug)]
enum CodecChoice {
    Gzip,
    XGzip,
    ZlibDeflate,
    Brotli,
    Zstd,
}

impl CodecChoice {
    fn from_byte(b: u8) -> Self {
        match b % 5 {
            0 => Self::Gzip,
            1 => Self::XGzip,
            2 => Self::ZlibDeflate,
            3 => Self::Brotli,
            _ => Self::Zstd,
        }
    }

    fn header_token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::XGzip => "x-gzip",
            Self::ZlibDeflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    fn encode(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Gzip | Self::XGzip => encode_gzip(data),
            Self::ZlibDeflate => encode_zlib_deflate(data),
            Self::Brotli => encode_brotli(data),
            Self::Zstd => encode_zstd(data),
        }
    }
}

fn fuzz_structured_roundtrip_and_limits(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(layer_count) = u.int_in_range(1..=2usize) else {
        return;
    };
    let Ok(prefix_unknown) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(include_identity) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(include_trailers) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(chunk_mode) = u.int_in_range(0..=3u8) else {
        return;
    };

    let mut codecs = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        let Ok(b) = u.arbitrary::<u8>() else {
            return;
        };
        codecs.push(CodecChoice::from_byte(b));
    }

    let Ok(plain_len) = u.int_in_range(1..=1024usize) else {
        return;
    };
    let Ok(plain_bytes) = u.bytes(plain_len) else {
        return;
    };

    // Apply encodings in RFC 9110 §8.4 application order (innermost first).
    let mut encoded = plain_bytes.to_vec();
    let mut header_tokens = Vec::new();
    if prefix_unknown {
        header_tokens.push("custom-inner");
    }
    if include_identity {
        header_tokens.push("identity");
    }
    for &codec in &codecs {
        encoded = codec.encode(&encoded);
        header_tokens.push(codec.header_token());
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_ENCODING,
        HeaderValue::from_str(&header_tokens.join(", ")).expect("valid Content-Encoding"),
    );
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&encoded.len().to_string()).expect("valid Content-Length"),
    );

    let accept = FuzzAcceptEncoding {
        gzip: true,
        deflate: true,
        brotli: true,
        zstd: true,
        max_decoded_size: Some(MAX_FUZZ_DECODED_CAP),
    };

    let encodings = parse_content_encodings(&headers);
    let slice_out = decompress_slice(&encoded, &encodings, accept)
        .expect("valid roundtrip payload must decode in slice mode")
        .expect("at least one supported encoding must decode");
    assert_eq!(
        slice_out, plain_bytes,
        "slice roundtrip mismatch for {header_tokens:?}"
    );

    let chunks = split_chunks(&encoded, chunk_mode, &mut u);
    let trailers = include_trailers.then(|| {
        let mut t = HeaderMap::new();
        t.insert(
            HeaderName::from_static("x-trailer-check"),
            HeaderValue::from_static("ok"),
        );
        t
    });
    let stream_out = decompress_streaming_chunks(headers.clone(), chunks, trailers.clone(), accept)
        .expect("valid roundtrip payload must decode in streaming mode");
    assert_eq!(
        stream_out.data, plain_bytes,
        "streaming roundtrip mismatch for {header_tokens:?}"
    );
    assert!(!stream_out.headers.contains_key(CONTENT_LENGTH));
    if prefix_unknown {
        assert_eq!(
            stream_out
                .headers
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("custom-inner"),
            "partial decode must retain unconsumed inner encoding"
        );
    } else {
        assert!(
            !stream_out.headers.contains_key(CONTENT_ENCODING),
            "full decode must strip Content-Encoding"
        );
    }
    if include_trailers {
        assert_eq!(
            stream_out
                .trailers
                .as_ref()
                .and_then(|t| t.get("x-trailer-check"))
                .and_then(|v| v.to_str().ok()),
            Some("ok"),
            "DecompressBody must preserve trailers"
        );
    }

    // Verify strict max_decoded_size enforcement when cap < plaintext length.
    if plain_bytes.len() >= 2 {
        let limit = (plain_bytes.len() - 1) as u64;
        let tight = FuzzAcceptEncoding {
            max_decoded_size: Some(limit),
            ..accept
        };
        let slice_err = decompress_slice(&encoded, &encodings, tight)
            .expect_err("payload exceeding max_decoded_size must fail in slice mode");
        assert_eq!(slice_err, FuzzDecompressError::SizeExceeded(limit));

        let tight_chunks = split_chunks(&encoded, 1, &mut u);
        let (_, stream_err) = decompress_streaming_chunks(headers, tight_chunks, None, tight)
            .expect_err("payload exceeding max_decoded_size must fail in streaming mode");
        assert_eq!(stream_err, FuzzDecompressError::SizeExceeded(limit));
    }
}

fn split_chunks(data: &[u8], mode: u8, u: &mut Unstructured<'_>) -> Vec<Bytes> {
    match mode {
        0 => vec![Bytes::copy_from_slice(data)],
        1 => {
            // Interleave empty chunks with small slices to stress DecompressBody loop.
            let mut out = Vec::new();
            out.push(Bytes::new());
            for chunk in data.chunks(7) {
                out.push(Bytes::copy_from_slice(chunk));
                out.push(Bytes::new());
            }
            out
        }
        2 => data.chunks(1).map(Bytes::copy_from_slice).collect(),
        _ => {
            let mut out = Vec::new();
            let mut pos = 0;
            while pos < data.len() {
                let remaining = data.len() - pos;
                let step = u.int_in_range(1..=remaining.min(64)).unwrap_or(remaining);
                out.push(Bytes::copy_from_slice(&data[pos..pos + step]));
                pos += step;
            }
            out
        }
    }
}

fn check_parsed_encodings(encodings: &[String]) {
    for enc in encodings {
        assert!(!enc.is_empty(), "parsed encoding must not be empty");
        assert_ne!(enc, "identity", "identity must be dropped");
        assert_ne!(enc, "x-gzip", "x-gzip must be canonicalized to gzip");
        assert_eq!(
            enc,
            &enc.to_ascii_lowercase(),
            "parsed encoding must be ASCII lowercase"
        );
    }
}
