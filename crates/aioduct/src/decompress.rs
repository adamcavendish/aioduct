#[cfg(test)]
use bytes::Bytes;
#[cfg(test)]
use http::header::ACCEPT_ENCODING;
use http::header::CONTENT_ENCODING;
use http::{HeaderMap, HeaderValue};

use crate::error::AioductError;
#[cfg(not(target_arch = "wasm32"))]
use crate::mode::ExecutionMode;

#[derive(Clone, Debug)]
pub(crate) struct AcceptEncoding {
    #[cfg(feature = "gzip")]
    pub gzip: bool,
    #[cfg(feature = "brotli")]
    pub brotli: bool,
    #[cfg(feature = "zstd")]
    pub zstd: bool,
    #[cfg(feature = "deflate")]
    pub deflate: bool,
    /// Maximum decompressed body size in bytes. `None` means unlimited.
    pub max_decoded_size: Option<u64>,
}

#[allow(clippy::derivable_impls)]
impl Default for AcceptEncoding {
    fn default() -> Self {
        Self {
            #[cfg(feature = "gzip")]
            gzip: true,
            #[cfg(feature = "brotli")]
            brotli: true,
            #[cfg(feature = "zstd")]
            zstd: true,
            #[cfg(feature = "deflate")]
            deflate: true,
            max_decoded_size: None,
        }
    }
}

impl AcceptEncoding {
    pub fn none() -> Self {
        Self {
            #[cfg(feature = "gzip")]
            gzip: false,
            #[cfg(feature = "brotli")]
            brotli: false,
            #[cfg(feature = "zstd")]
            zstd: false,
            #[cfg(feature = "deflate")]
            deflate: false,
            max_decoded_size: None,
        }
    }

    pub fn header_value(&self) -> Option<HeaderValue> {
        //= references/rfc/rfc9110.txt#section-12.5.3
        //# When sent by a user agent in a request, Accept-Encoding indicates the
        //# content codings acceptable in a response.
        //
        //= references/rfc/rfc9110.txt#section-5.6.1.1
        //# In any production that uses the list construct, a sender MUST NOT
        //# generate empty list elements.
        #[allow(unused_mut)]
        let mut parts: Vec<&str> = Vec::new();

        #[cfg(feature = "zstd")]
        if self.zstd {
            parts.push("zstd");
        }
        #[cfg(feature = "gzip")]
        if self.gzip {
            parts.push("gzip");
        }
        #[cfg(feature = "deflate")]
        if self.deflate {
            parts.push("deflate");
        }
        #[cfg(feature = "brotli")]
        if self.brotli {
            parts.push("br");
        }

        if parts.is_empty() {
            return None;
        }

        HeaderValue::from_str(&parts.join(", ")).ok()
    }

    /// Return a copy of this configuration whose `max_decoded_size` is capped
    /// at the stricter of the existing limit and `limit`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_max_decoded_size(&self, limit: Option<u64>) -> Self {
        let mut accept = self.clone();
        accept.max_decoded_size = match (self.max_decoded_size, limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        accept
    }

    pub fn is_empty(&self) -> bool {
        #[allow(unused_mut)]
        let mut empty = true;
        #[cfg(feature = "gzip")]
        {
            empty = empty && !self.gzip;
        }
        #[cfg(feature = "brotli")]
        {
            empty = empty && !self.brotli;
        }
        #[cfg(feature = "zstd")]
        {
            empty = empty && !self.zstd;
        }
        #[cfg(feature = "deflate")]
        {
            empty = empty && !self.deflate;
        }
        empty
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn supports_encoding(&self, encoding: &str) -> bool {
        #[cfg(feature = "gzip")]
        if (encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip"))
            && self.gzip
        {
            return true;
        }
        #[cfg(feature = "deflate")]
        if encoding.eq_ignore_ascii_case("deflate") && self.deflate {
            return true;
        }
        #[cfg(feature = "brotli")]
        if encoding.eq_ignore_ascii_case("br") && self.brotli {
            return true;
        }
        #[cfg(feature = "zstd")]
        if encoding.eq_ignore_ascii_case("zstd") && self.zstd {
            return true;
        }
        let _ = encoding;
        false
    }

    /// Whether at least the outermost coding in `encodings` (in
    /// `Content-Encoding` application order) will be decoded by this
    /// configuration, matching [`maybe_decompress`] and [`decompress_slice`].
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn will_decode(&self, encodings: &[String]) -> bool {
        encodings
            .last()
            .is_some_and(|outermost| self.supports_encoding(outermost))
    }
}

#[cfg(test)]
pub(crate) fn set_accept_encoding(headers: &mut HeaderMap, accept: &AcceptEncoding) {
    if !headers.contains_key(ACCEPT_ENCODING)
        && let Some(value) = accept.header_value()
    {
        headers.insert(ACCEPT_ENCODING, value);
    }
}

/// Parse and normalize all `Content-Encoding` header values in application order.
///
/// Combines multiple `Content-Encoding` header lines and comma-separated lists per
/// RFC 9110 §5.3 and §8.4, trims HTTP OWS (`SP` / `HTAB`), lowercases tokens,
/// canonicalizes `"x-gzip"` to `"gzip"` (RFC 9110 §8.4.1.3), and drops empty
/// entries and `"identity"`.
pub(crate) fn parse_content_encodings(headers: &HeaderMap) -> Vec<String> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let raw = String::from_utf8_lossy(value.as_bytes());
        for token in raw.split(',').map(|s| s.trim_matches([' ', '\t'])) {
            //= references/rfc/rfc9110.txt#section-5.6.1.2
            //# Empty elements do not contribute to the count of elements present.  A
            //# recipient MUST parse and ignore a reasonable number of empty list
            //# elements: enough to handle common mistakes by senders that merge
            //# values, but not so much that they could be used as a denial-of-
            //# service mechanism.
            //
            //= references/rfc/rfc9110.txt#section-8.4
            //# Note that the coding named "identity" is reserved
            //# for its special role in Accept-Encoding and thus SHOULD NOT be
            //# included.
            //
            //= references/rfc/rfc9110.txt#section-12.5.3
            //# An "identity" token is used as a synonym for "no encoding" in order
            //# to communicate when no encoding is preferred.
            if !token.is_empty() && !token.eq_ignore_ascii_case("identity") {
                //= references/rfc/rfc9110.txt#section-8.4.1
                //# All content codings are case-insensitive and ought to be registered
                //# within the "HTTP Content Coding Registry", as described in
                //# Section 16.6
                //
                //= references/rfc/rfc9110.txt#section-8.4.1.3
                //# The "gzip" coding is an LZ77 coding with a 32-bit Cyclic Redundancy
                //# Check (CRC) that is commonly produced by the gzip file compression
                //# program [RFC1952].  A recipient SHOULD consider "x-gzip" to be
                //# equivalent to "gzip".
                let normalized = if token.eq_ignore_ascii_case("x-gzip") {
                    "gzip".to_owned()
                } else {
                    token.to_ascii_lowercase()
                };
                encodings.push(normalized);
            }
        }
    }
    encodings
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn maybe_decompress<M: ExecutionMode>(
    headers: &mut HeaderMap,
    body: M::BoxBody,
    accept: &AcceptEncoding,
) -> M::BoxBody {
    if accept.is_empty() {
        return body;
    }

    #[cfg(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    ))]
    {
        decompress_impl::<M>(headers, body, accept)
    }

    #[cfg(not(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )))]
    {
        let _ = headers;
        body
    }
}

/// Typed error raised inside a streaming or buffered decoder when decoded
/// output exceeds the active size cap.
#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecodedSizeExceeded {
    pub(crate) limit_bytes: u64,
}

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
impl std::fmt::Display for DecodedSizeExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "decompressed body exceeds max size of {} bytes",
            self.limit_bytes
        )
    }
}

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
impl std::error::Error for DecodedSizeExceeded {}

/// If `err` was caused by a decoder exceeding `max_decoded_size`, return the
/// enforced byte limit.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn decoded_size_exceeded_limit(err: &AioductError) -> Option<u64> {
    #[cfg(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    ))]
    {
        let mut cursor: &(dyn std::error::Error + 'static) = err;
        loop {
            if let Some(exceeded) = cursor.downcast_ref::<DecodedSizeExceeded>() {
                return Some(exceeded.limit_bytes);
            }
            if let Some(io_err) = cursor.downcast_ref::<std::io::Error>()
                && let Some(inner) = io_err.get_ref()
                && let Some(exceeded) = inner.downcast_ref::<DecodedSizeExceeded>()
            {
                return Some(exceeded.limit_bytes);
            }
            cursor = cursor.source()?;
        }
    }
    #[cfg(not(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )))]
    {
        let _ = err;
        None
    }
}

/// Decompress a complete, reassembled byte slice according to `encodings` and `accept`.
///
/// Applies decoders from outermost to innermost encoding (reverse of `Content-Encoding`
/// order, RFC 9110 §8.4), enforces `accept.max_decoded_size`, and stops at the first
/// unsupported or disabled encoding just like streaming `maybe_decompress`.
///
/// Returns `Ok(None)` when no decoder applies (leaving the caller's buffer untouched
/// without copying).
pub(crate) fn decompress_slice(
    data: &[u8],
    encodings: &[String],
    accept: &AcceptEncoding,
) -> Result<Option<Vec<u8>>, AioductError> {
    if data.is_empty() || encodings.is_empty() || accept.is_empty() {
        return Ok(None);
    }

    #[cfg(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    ))]
    {
        decompress_slice_impl(data, encodings, accept)
    }

    #[cfg(not(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )))]
    {
        let _ = (encodings, accept);
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) fn decompress_bytes(
    data: Bytes,
    encodings: &[String],
    accept: &AcceptEncoding,
) -> Result<Bytes, AioductError> {
    match decompress_slice(&data, encodings, accept)? {
        Some(decoded) => Ok(Bytes::from(decoded)),
        None => Ok(data),
    }
}

// ---------- decompression impl (only compiled when at least one codec is enabled) ----------

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
mod imp {
    use std::io::Write;
    #[cfg(not(target_arch = "wasm32"))]
    use std::pin::Pin;
    #[cfg(not(target_arch = "wasm32"))]
    use std::task::{Context, Poll};

    #[cfg(not(target_arch = "wasm32"))]
    use bytes::Bytes;
    #[cfg(not(target_arch = "wasm32"))]
    use http::HeaderMap;
    #[cfg(not(target_arch = "wasm32"))]
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};

    use crate::error::AioductError;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::mode::ExecutionMode;

    #[cfg(not(target_arch = "wasm32"))]
    use super::parse_content_encodings;
    use super::{AcceptEncoding, DecodedSizeExceeded};

    struct BoundedBuf {
        buf: Vec<u8>,
        total_written: u64,
        max_decoded_size: Option<u64>,
    }

    impl BoundedBuf {
        fn new(max_decoded_size: Option<u64>) -> Self {
            Self {
                buf: Vec::new(),
                total_written: 0,
                max_decoded_size,
            }
        }

        fn take(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.buf)
        }
    }

    impl Write for BoundedBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let new_total = self.total_written.saturating_add(data.len() as u64);
            if let Some(max) = self.max_decoded_size
                && new_total > max
            {
                return Err(std::io::Error::other(DecodedSizeExceeded {
                    limit_bytes: max,
                }));
            }
            self.buf.extend_from_slice(data);
            self.total_written = new_total;
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    enum StreamDecoder {
        #[cfg(feature = "gzip")]
        Gzip(flate2::write::GzDecoder<BoundedBuf>),
        #[cfg(feature = "deflate")]
        Deflate(flate2::write::ZlibDecoder<BoundedBuf>),
        #[cfg(feature = "brotli")]
        Brotli(Box<brotli::DecompressorWriter<BoundedBuf>>),
        #[cfg(feature = "zstd")]
        Zstd(zstd::stream::write::Decoder<'static, BoundedBuf>),
    }

    impl StreamDecoder {
        fn write_chunk(&mut self, data: &[u8]) -> Result<(), AioductError> {
            match self {
                #[cfg(feature = "gzip")]
                StreamDecoder::Gzip(d) => d
                    .write_all(data)
                    .map_err(|e| AioductError::Other(Box::new(e))),
                #[cfg(feature = "deflate")]
                StreamDecoder::Deflate(d) => d
                    .write_all(data)
                    .map_err(|e| AioductError::Other(Box::new(e))),
                #[cfg(feature = "brotli")]
                StreamDecoder::Brotli(d) => d
                    .write_all(data)
                    .map_err(|e| AioductError::Other(Box::new(e))),
                #[cfg(feature = "zstd")]
                StreamDecoder::Zstd(d) => d
                    .write_all(data)
                    .map_err(|e| AioductError::Other(Box::new(e))),
            }
        }

        fn take_output(&mut self) -> Vec<u8> {
            match self {
                #[cfg(feature = "gzip")]
                StreamDecoder::Gzip(d) => d.get_mut().take(),
                #[cfg(feature = "deflate")]
                StreamDecoder::Deflate(d) => d.get_mut().take(),
                #[cfg(feature = "brotli")]
                StreamDecoder::Brotli(d) => d.get_mut().take(),
                #[cfg(feature = "zstd")]
                StreamDecoder::Zstd(d) => d.get_mut().take(),
            }
        }

        fn finish(self) -> Result<Vec<u8>, AioductError> {
            match self {
                #[cfg(feature = "gzip")]
                StreamDecoder::Gzip(d) => d
                    .finish()
                    .map(|b| b.buf)
                    .map_err(|e| AioductError::Other(Box::new(e))),
                #[cfg(feature = "deflate")]
                StreamDecoder::Deflate(d) => d
                    .finish()
                    .map(|b| b.buf)
                    .map_err(|e| AioductError::Other(Box::new(e))),
                #[cfg(feature = "brotli")]
                StreamDecoder::Brotli(mut d) => {
                    d.close().map_err(|e| AioductError::Other(Box::new(e)))?;
                    Ok(d.get_mut().take())
                }
                #[cfg(feature = "zstd")]
                StreamDecoder::Zstd(d) => d
                    .finish()
                    .map(|b| b.buf)
                    .map_err(|e| AioductError::Other(Box::new(e))),
            }
        }

        #[cfg(feature = "gzip")]
        fn new_gzip(max_decoded_size: Option<u64>) -> Self {
            StreamDecoder::Gzip(flate2::write::GzDecoder::new(BoundedBuf::new(
                max_decoded_size,
            )))
        }

        #[cfg(feature = "deflate")]
        fn new_deflate(max_decoded_size: Option<u64>) -> Self {
            //= references/rfc/rfc9110.txt#section-8.4.1.2
            //# The "deflate" coding is a "zlib" data format [RFC1950] containing a
            //# "deflate" compressed data stream [RFC1951] that uses a combination of
            //# the Lempel-Ziv (LZ77) compression algorithm and Huffman coding.
            StreamDecoder::Deflate(flate2::write::ZlibDecoder::new(BoundedBuf::new(
                max_decoded_size,
            )))
        }

        #[cfg(feature = "brotli")]
        fn new_brotli(max_decoded_size: Option<u64>) -> Self {
            StreamDecoder::Brotli(Box::new(brotli::DecompressorWriter::new(
                BoundedBuf::new(max_decoded_size),
                4096,
            )))
        }

        #[cfg(feature = "zstd")]
        fn new_zstd(max_decoded_size: Option<u64>) -> Result<Self, AioductError> {
            Ok(StreamDecoder::Zstd(
                zstd::stream::write::Decoder::new(BoundedBuf::new(max_decoded_size))
                    .map_err(|e| AioductError::Other(Box::new(e)))?,
            ))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub struct DecompressBody<B> {
        body: B,
        decoder: Option<StreamDecoder>,
        pending_trailers: Option<hyper::body::Frame<Bytes>>,
        finished: bool,
        has_data: bool,
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<B> http_body::Body for DecompressBody<B>
    where
        B: http_body::Body<Data = Bytes, Error = AioductError> + Unpin,
    {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, AioductError>>> {
            let this = self.get_mut();
            if let Some(trailers) = this.pending_trailers.take() {
                return Poll::Ready(Some(Ok(trailers)));
            }
            if this.finished {
                return Poll::Ready(None);
            }

            loop {
                match Pin::new(&mut this.body).poll_frame(cx) {
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) => {
                            if let Some(decoder) = this.decoder.as_mut() {
                                if data.is_empty() {
                                    continue;
                                }
                                this.has_data = true;
                                if let Err(e) = decoder.write_chunk(&data) {
                                    this.finished = true;
                                    return Poll::Ready(Some(Err(e)));
                                }
                                let output = decoder.take_output();
                                if output.is_empty() {
                                    continue;
                                }
                                return Poll::Ready(Some(Ok(hyper::body::Frame::data(
                                    Bytes::from(output),
                                ))));
                            } else {
                                return Poll::Ready(Some(Ok(hyper::body::Frame::data(data))));
                            }
                        }
                        Err(trailers) => {
                            if let Some(decoder) = this.decoder.take() {
                                this.finished = true;
                                if this.has_data {
                                    return match decoder.finish() {
                                        Ok(remaining) if !remaining.is_empty() => {
                                            this.pending_trailers = Some(trailers);
                                            Poll::Ready(Some(Ok(hyper::body::Frame::data(
                                                Bytes::from(remaining),
                                            ))))
                                        }
                                        Ok(_) => Poll::Ready(Some(Ok(trailers))),
                                        Err(e) => Poll::Ready(Some(Err(e))),
                                    };
                                }
                            }
                            return Poll::Ready(Some(Ok(trailers)));
                        }
                    },
                    Poll::Ready(Some(Err(e))) => {
                        this.finished = true;
                        return Poll::Ready(Some(Err(e)));
                    }
                    Poll::Ready(None) => {
                        this.finished = true;
                        if let Some(decoder) = this.decoder.take() {
                            if !this.has_data {
                                return Poll::Ready(None);
                            }
                            return match decoder.finish() {
                                Ok(remaining) => {
                                    if !remaining.is_empty() {
                                        Poll::Ready(Some(Ok(hyper::body::Frame::data(
                                            Bytes::from(remaining),
                                        ))))
                                    } else {
                                        Poll::Ready(None)
                                    }
                                }
                                Err(e) => Poll::Ready(Some(Err(e))),
                            };
                        } else {
                            return Poll::Ready(None);
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    fn make_decoder(
        encoding: &str,
        accept: &AcceptEncoding,
    ) -> Option<Result<StreamDecoder, AioductError>> {
        let max = accept.max_decoded_size;
        #[cfg(feature = "gzip")]
        if (encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip"))
            && accept.gzip
        {
            return Some(Ok(StreamDecoder::new_gzip(max)));
        }
        #[cfg(feature = "deflate")]
        if encoding.eq_ignore_ascii_case("deflate") && accept.deflate {
            return Some(Ok(StreamDecoder::new_deflate(max)));
        }
        #[cfg(feature = "brotli")]
        if encoding.eq_ignore_ascii_case("br") && accept.brotli {
            return Some(Ok(StreamDecoder::new_brotli(max)));
        }
        #[cfg(feature = "zstd")]
        if encoding.eq_ignore_ascii_case("zstd") && accept.zstd {
            return Some(StreamDecoder::new_zstd(max));
        }
        None
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn decompress_impl<M: ExecutionMode>(
        headers: &mut HeaderMap,
        body: M::BoxBody,
        accept: &AcceptEncoding,
    ) -> M::BoxBody {
        let encodings = parse_content_encodings(headers);

        if encodings.is_empty() {
            return body;
        }

        let mut current_body = body;
        let mut decoded_count = 0;

        //= references/rfc/rfc9110.txt#section-8.4
        //# If one or more encodings have been applied to a representation, the
        //# sender that applied the encodings MUST generate a Content-Encoding
        //# header field that lists the content codings in the order in which
        //# they were applied.
        for encoding in encodings.iter().rev() {
            match make_decoder(encoding, accept) {
                Some(Ok(decoder)) => {
                    decoded_count += 1;
                    let decompress = DecompressBody {
                        body: current_body,
                        decoder: Some(decoder),
                        pending_trailers: None,
                        finished: false,
                        has_data: false,
                    };
                    current_body = M::box_decompress_body(decompress);
                }
                Some(Err(_)) | None => break,
            }
        }

        if decoded_count > 0 {
            //= references/rfc/rfc9110.txt#section-8.4
            //# Unlike Transfer-Encoding (Section 6.1 of [HTTP/1.1]), the codings
            //# listed in Content-Encoding are a characteristic of the
            //# representation; the representation is defined in terms of the coded
            //# form, and all other metadata about the representation is about the
            //# coded form unless otherwise noted in the metadata definition.
            headers.remove(CONTENT_LENGTH);
            if decoded_count >= encodings.len() {
                headers.remove(CONTENT_ENCODING);
            } else {
                let remaining = &encodings[..encodings.len() - decoded_count];
                if let Ok(val) = remaining.join(", ").parse() {
                    headers.insert(CONTENT_ENCODING, val);
                }
            }
        }

        current_body
    }

    pub(super) fn decompress_slice_impl(
        data: &[u8],
        encodings: &[String],
        accept: &AcceptEncoding,
    ) -> Result<Option<Vec<u8>>, AioductError> {
        const DECODE_CHUNK_SIZE: usize = 16 * 1024;

        let mut owned: Option<Vec<u8>> = None;
        //= references/rfc/rfc9110.txt#section-8.4
        //# If one or more encodings have been applied to a representation, the
        //# sender that applied the encodings MUST generate a Content-Encoding
        //# header field that lists the content codings in the order in which
        //# they were applied.
        for encoding in encodings.iter().rev() {
            let input = owned.as_deref().unwrap_or(data);
            if input.is_empty() {
                break;
            }
            let mut decoder = match make_decoder(encoding, accept) {
                Some(Ok(decoder)) => decoder,
                Some(Err(err)) => return Err(err),
                None => break,
            };

            let mut decoded = Vec::new();
            for chunk in input.chunks(DECODE_CHUNK_SIZE) {
                decoder.write_chunk(chunk)?;
                let out = decoder.take_output();
                if !out.is_empty() {
                    decoded.extend_from_slice(&out);
                }
            }

            let remaining = decoder.finish()?;
            if !remaining.is_empty() {
                decoded.extend_from_slice(&remaining);
            }

            owned = Some(decoded);
        }

        Ok(owned)
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )
))]
pub(crate) use imp::DecompressBody;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )
))]
use imp::decompress_impl;
#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
use imp::decompress_slice_impl;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};

    #[derive(Clone, Copy, Debug, Default)]
    pub struct FuzzAcceptEncoding {
        pub gzip: bool,
        pub deflate: bool,
        pub brotli: bool,
        pub zstd: bool,
        pub max_decoded_size: Option<u64>,
    }

    impl FuzzAcceptEncoding {
        fn to_inner(self) -> super::AcceptEncoding {
            let mut accept = super::AcceptEncoding::none();
            #[cfg(feature = "gzip")]
            {
                accept.gzip = self.gzip;
            }
            #[cfg(feature = "deflate")]
            {
                accept.deflate = self.deflate;
            }
            #[cfg(feature = "brotli")]
            {
                accept.brotli = self.brotli;
            }
            #[cfg(feature = "zstd")]
            {
                accept.zstd = self.zstd;
            }
            accept.max_decoded_size = self.max_decoded_size;
            accept
        }

        pub fn header_value(self) -> Option<HeaderValue> {
            self.to_inner().header_value()
        }

        pub fn is_empty(self) -> bool {
            self.to_inner().is_empty()
        }

        pub fn with_max_decoded_size(self, limit: Option<u64>) -> Self {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let capped = self.to_inner().with_max_decoded_size(limit);
                Self {
                    max_decoded_size: capped.max_decoded_size,
                    ..self
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = limit;
                self
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FuzzDecompressError {
        SizeExceeded(u64),
        Other(String),
    }

    fn map_error(err: crate::error::AioductError) -> FuzzDecompressError {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(limit) = super::decoded_size_exceeded_limit(&err) {
            return FuzzDecompressError::SizeExceeded(limit);
        }
        FuzzDecompressError::Other(err.to_string())
    }

    pub fn parse_content_encodings(headers: &HeaderMap) -> Vec<String> {
        super::parse_content_encodings(headers)
    }

    pub fn decompress_slice(
        data: &[u8],
        encodings: &[String],
        accept: FuzzAcceptEncoding,
    ) -> Result<Option<Vec<u8>>, FuzzDecompressError> {
        super::decompress_slice(data, encodings, &accept.to_inner()).map_err(map_error)
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct SyncChunkBody {
        frames: VecDeque<hyper::body::Frame<Bytes>>,
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl http_body::Body for SyncChunkBody {
        type Data = Bytes;
        type Error = crate::error::AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.frames.pop_front().map(Ok))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[derive(Debug)]
    pub struct FuzzStreamOutcome {
        pub headers: HeaderMap,
        pub data: Vec<u8>,
        pub trailers: Option<HeaderMap>,
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn decompress_streaming_chunks(
        mut headers: HeaderMap,
        chunks: Vec<Bytes>,
        trailers: Option<HeaderMap>,
        accept: FuzzAcceptEncoding,
    ) -> Result<FuzzStreamOutcome, (HeaderMap, FuzzDecompressError)> {
        let mut frames: VecDeque<hyper::body::Frame<Bytes>> =
            chunks.into_iter().map(hyper::body::Frame::data).collect();
        if let Some(t) = trailers {
            frames.push_back(hyper::body::Frame::trailers(t));
        }
        let body = crate::body::box_send_body(SyncChunkBody { frames });
        let mut decompressed = super::maybe_decompress::<crate::mode::SendMode>(
            &mut headers,
            body,
            &accept.to_inner(),
        );

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = Vec::new();
        let mut out_trailers = None;
        loop {
            match http_body::Body::poll_frame(decompressed.as_mut(), &mut cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(frame) => {
                        if let Ok(t) = frame.into_trailers() {
                            out_trailers = Some(t);
                        }
                    }
                },
                Poll::Ready(Some(Err(err))) => return Err((headers, map_error(err))),
                Poll::Ready(None) => {
                    return Ok(FuzzStreamOutcome {
                        headers,
                        data: out,
                        trailers: out_trailers,
                    });
                }
                Poll::Pending => {
                    return Err((
                        headers,
                        FuzzDecompressError::Other("unexpected Poll::Pending on sync body".into()),
                    ));
                }
            }
        }
    }

    #[cfg(feature = "gzip")]
    pub fn encode_gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let _ = enc.write_all(data);
        enc.finish().unwrap_or_default()
    }

    #[cfg(feature = "deflate")]
    pub fn encode_zlib_deflate(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        let _ = enc.write_all(data);
        enc.finish().unwrap_or_default()
    }

    #[cfg(feature = "brotli")]
    pub fn encode_brotli(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 1, 20);
            let _ = enc.write_all(data);
        }
        out
    }

    #[cfg(feature = "zstd")]
    pub fn encode_zstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 1).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
