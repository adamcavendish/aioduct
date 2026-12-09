use bytes::Bytes;
use http::HeaderMap;
#[cfg(test)]
use http::header::ACCEPT_ENCODING;
use http::header::CONTENT_ENCODING;

use crate::body::RequestBodySend;
use crate::error::AioductError;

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

    pub fn header_value(&self) -> Option<http::HeaderValue> {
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

        http::HeaderValue::from_str(&parts.join(", ")).ok()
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
/// RFC 9110 §5.3 and §8.4, trims whitespace, lowercases tokens, canonicalizes
/// `"x-gzip"` to `"gzip"` (RFC 9110 §8.4.1.3), and drops empty entries and
/// `"identity"`.
pub(crate) fn parse_content_encodings(headers: &HeaderMap) -> Vec<String> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let raw = String::from_utf8_lossy(value.as_bytes());
        for token in raw.split(',').map(str::trim) {
            if !token.is_empty() && !token.eq_ignore_ascii_case("identity") {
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

pub(crate) fn maybe_decompress(
    headers: &mut HeaderMap,
    body: RequestBodySend,
    accept: &AcceptEncoding,
) -> RequestBodySend {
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
        decompress_impl(headers, body, accept)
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

/// Decompress a complete, reassembled representation according to `encodings` and `accept`.
///
/// Applies decoders from outermost to innermost encoding (reverse of `Content-Encoding`
/// order, RFC 9110 §8.4), enforces `accept.max_decoded_size`, and stops at the first
/// unsupported or disabled encoding just like streaming [`maybe_decompress`].
pub(crate) fn decompress_bytes(
    data: Bytes,
    encodings: &[String],
    accept: &AcceptEncoding,
) -> Result<Bytes, AioductError> {
    if data.is_empty() || encodings.is_empty() || accept.is_empty() {
        return Ok(data);
    }

    #[cfg(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    ))]
    {
        decompress_bytes_impl(data, encodings, accept)
    }

    #[cfg(not(any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )))]
    {
        let _ = (encodings, accept);
        Ok(data)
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
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::HeaderMap;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body_util::BodyExt;

    use crate::body::RequestBodySend;
    use crate::error::AioductError;

    use super::{AcceptEncoding, parse_content_encodings};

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
                return Err(std::io::Error::other(format!(
                    "decompressed body exceeds max size of {max} bytes"
                )));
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

    struct DecompressBody {
        body: RequestBodySend,
        decoder: Option<StreamDecoder>,
        finished: bool,
        has_data: bool,
    }

    impl http_body::Body for DecompressBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, AioductError>>> {
            if self.finished {
                return Poll::Ready(None);
            }

            loop {
                match Pin::new(&mut self.body).poll_frame(cx) {
                    Poll::Ready(Some(Ok(frame))) => {
                        match frame.into_data() {
                            Ok(data) => {
                                if self.decoder.is_some() {
                                    self.has_data = true;
                                    // SAFETY: we just checked is_some() above and nothing
                                    // removes the decoder between the check and this line.
                                    #[allow(clippy::unwrap_used)]
                                    let decoder = self.decoder.as_mut().unwrap();
                                    if let Err(e) = decoder.write_chunk(&data) {
                                        self.finished = true;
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
                            Err(frame) => return Poll::Ready(Some(Ok(frame))),
                        }
                    }
                    Poll::Ready(Some(Err(e))) => {
                        self.finished = true;
                        return Poll::Ready(Some(Err(e)));
                    }
                    Poll::Ready(None) => {
                        self.finished = true;
                        if let Some(decoder) = self.decoder.take() {
                            if !self.has_data {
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

    pub(super) fn decompress_impl(
        headers: &mut HeaderMap,
        body: RequestBodySend,
        accept: &AcceptEncoding,
    ) -> RequestBodySend {
        let encodings = parse_content_encodings(headers);

        if encodings.is_empty() {
            return body;
        }

        let mut current_body = body;
        let mut decoded_count = 0;

        for encoding in encodings.iter().rev() {
            match make_decoder(encoding, accept) {
                Some(Ok(decoder)) => {
                    decoded_count += 1;
                    let decompress = DecompressBody {
                        body: current_body,
                        decoder: Some(decoder),
                        finished: false,
                        has_data: false,
                    };
                    current_body = decompress.boxed_unsync();
                }
                Some(Err(_)) => return current_body,
                None => break,
            }
        }

        if decoded_count > 0 {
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

    pub(super) fn decompress_bytes_impl(
        data: Bytes,
        encodings: &[String],
        accept: &AcceptEncoding,
    ) -> Result<Bytes, AioductError> {
        const DECODE_CHUNK_SIZE: usize = 16 * 1024;

        let mut current = data;
        for encoding in encodings.iter().rev() {
            if current.is_empty() {
                break;
            }
            let mut decoder = match make_decoder(encoding, accept) {
                Some(Ok(decoder)) => decoder,
                Some(Err(err)) => return Err(err),
                None => break,
            };

            let mut decoded = Vec::new();
            for chunk in current.chunks(DECODE_CHUNK_SIZE) {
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

            current = Bytes::from(decoded);
        }

        Ok(current)
    }
}

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
use imp::{decompress_bytes_impl, decompress_impl};

#[cfg(test)]
mod tests;
