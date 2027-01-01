use std::fmt::Write as _;

use bytes::{BufMut, Bytes, BytesMut};

use crate::body::StreamingBody;
use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};

/// Builder for multipart request bodies (default subtype `form-data`).
///
/// Defaults to [`SendMode`]; use [`Multipart::local`] for `!Send` streaming
/// parts on completion-based runtimes (`compio`).
pub struct Multipart<M: ExecutionMode = SendMode> {
    boundary: String,
    subtype: String,
    parts: Vec<Part<M>>,
}

/// A single part in a multipart body.
///
/// Defaults to [`SendMode`]; use `Part<LocalMode>` (via [`Part::stream`] with
/// [`StreamingBody<LocalMode>`](crate::body::StreamingBody)) for `!Send` streaming parts.
pub struct Part<M: ExecutionMode = SendMode> {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    headers: Vec<(String, String)>,
    body: PartBody<M>,
}

enum PartBody<M: ExecutionMode> {
    Buffered(Bytes),
    Streaming(StreamingBody<M>),
}

impl<M: ExecutionMode> std::fmt::Debug for Multipart<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Multipart").finish()
    }
}

impl<M: ExecutionMode> std::fmt::Debug for Part<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Part").field("name", &self.name).finish()
    }
}

impl Part<SendMode> {
    /// Create a new part with the given field name and text body.
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::buffered(name, Bytes::from(value.into()))
    }

    /// Create a new part with the given field name and bytes body.
    pub fn bytes(name: impl Into<String>, data: impl Into<Bytes>) -> Self {
        Self::buffered(name, data.into())
    }

    /// Widen a [`SendMode`] part into a [`LocalMode`] part.
    pub fn into_local(self) -> Part<LocalMode> {
        Part {
            name: self.name,
            filename: self.filename,
            content_type: self.content_type,
            headers: self.headers,
            body: match self.body {
                PartBody::Buffered(bytes) => PartBody::Buffered(bytes),
                PartBody::Streaming(body) => PartBody::Streaming(body.into_local()),
            },
        }
    }
}

impl From<Part<SendMode>> for Part<LocalMode> {
    #[inline]
    fn from(part: Part<SendMode>) -> Self {
        part.into_local()
    }
}

impl<M: ExecutionMode> Part<M> {
    fn buffered(name: impl Into<String>, data: Bytes) -> Self {
        Self {
            name: name.into(),
            filename: None,
            content_type: None,
            headers: Vec::new(),
            body: PartBody::Buffered(data),
        }
    }

    /// Create a new part with a streaming body.
    pub fn stream(name: impl Into<String>, body: StreamingBody<M>) -> Self {
        Self {
            name: name.into(),
            filename: None,
            content_type: None,
            headers: Vec::new(),
            body: PartBody::Streaming(body),
        }
    }

    /// Set the filename for this part.
    pub fn file_name(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Set the MIME type for this part.
    pub fn mime_str(mut self, mime: impl Into<String>) -> Self {
        self.content_type = Some(mime.into());
        self
    }

    /// Add a custom header to this part.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn is_streaming(&self) -> bool {
        matches!(self.body, PartBody::Streaming(_))
    }
}

impl Default for Multipart<SendMode> {
    fn default() -> Self {
        Self::new()
    }
}

impl Multipart<SendMode> {
    /// Create an empty [`SendMode`] multipart body with a random 128-bit
    /// boundary sampled from OS entropy, falling back to a non-cryptographic
    /// counter-mixed PRNG if OS entropy is unavailable (use
    /// [`Multipart::with_boundary`] for deterministic output).
    pub fn new() -> Self {
        Self::empty()
    }

    /// Widen a [`SendMode`] multipart body into a [`LocalMode`] multipart body.
    pub fn into_local(self) -> Multipart<LocalMode> {
        Multipart {
            boundary: self.boundary,
            subtype: self.subtype,
            parts: self.parts.into_iter().map(Part::into_local).collect(),
        }
    }
}

impl Multipart<LocalMode> {
    /// Create an empty [`LocalMode`] multipart body that accepts `!Send`
    /// streaming parts, with a random 128-bit boundary sampled from OS entropy,
    /// falling back to a non-cryptographic counter-mixed PRNG if OS entropy is
    /// unavailable (use [`Multipart::with_boundary`] for deterministic output).
    pub fn local() -> Self {
        Self::empty()
    }
}

impl From<Multipart<SendMode>> for Multipart<LocalMode> {
    #[inline]
    fn from(multipart: Multipart<SendMode>) -> Self {
        multipart.into_local()
    }
}

impl<M: ExecutionMode> Multipart<M> {
    fn empty() -> Self {
        Self::empty_with_entropy(crate::entropy::non_crypto_random_bytes::<16>())
    }

    fn empty_with_entropy(entropy: [u8; 16]) -> Self {
        Self {
            boundary: format_boundary(entropy),
            subtype: "form-data".to_owned(),
            parts: Vec::new(),
        }
    }

    /// Use a caller-supplied boundary instead of the generated one.
    ///
    /// The boundary must be 1–70 characters from the RFC 2046 `bcharsnospace`
    /// set (alphanumerics and ``'()+_,-./:=?``). Returns an error otherwise.
    /// Useful for reproducing WebKit-style boundaries or deterministic tests.
    ///
    /// # Caller responsibility
    ///
    /// Per RFC 2046, the boundary must not appear inside any part body. The
    /// default generated boundary is random, so collisions are effectively
    /// impossible; a caller-supplied boundary removes that guarantee. Choose a
    /// boundary that cannot occur in your part data, or framing will be
    /// corrupted. This is not validated here (streaming bodies cannot be
    /// scanned without buffering).
    pub fn with_boundary(
        mut self,
        boundary: impl Into<String>,
    ) -> Result<Self, crate::error::AioductError> {
        let boundary = boundary.into();
        validate_boundary(&boundary)?;
        self.boundary = boundary;
        Ok(self)
    }

    /// Set the multipart subtype (the part after `multipart/`).
    ///
    /// Defaults to `form-data`. Use e.g. `mixed` or `related` for other
    /// multipart kinds. The subtype must be a non-empty RFC 7230 token.
    pub fn subtype(
        mut self,
        subtype: impl Into<String>,
    ) -> Result<Self, crate::error::AioductError> {
        let subtype = subtype.into();
        validate_token(&subtype, "multipart subtype")?;
        self.subtype = subtype;
        Ok(self)
    }

    /// Add a text field.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.parts
            .push(Part::buffered(name, Bytes::from(value.into())));
        self
    }

    /// Add a file part with name, filename, content type, and data.
    pub fn file(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        data: impl Into<Bytes>,
    ) -> Self {
        self.parts.push(
            Part::buffered(name, data.into())
                .file_name(filename)
                .mime_str(content_type),
        );
        self
    }

    /// Add a pre-built [`Part`].
    pub fn part(mut self, part: impl Into<Part<M>>) -> Self {
        //= references/rfc/rfc7578.txt#section-4.3
        //# To match widely deployed implementations, multiple files MUST be sent
        //# by supplying each file in a separate part but all with the same
        //# "name" parameter.
        //
        //= references/rfc/rfc7578.txt#section-5.2
        //# Form parts with identical field names MUST NOT be
        //# coalesced.
        self.parts.push(part.into());
        self
    }

    /// Whether any part has a streaming body.
    pub fn has_streaming_parts(&self) -> bool {
        self.parts.iter().any(|p| p.is_streaming())
    }

    /// Return the MIME boundary string.
    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    /// Return the full `Content-Type` header value including boundary.
    pub fn content_type(&self) -> String {
        //= references/rfc/rfc7578.txt#section-4.1
        //# As with other multipart types, the parts are delimited with a
        //# boundary delimiter, constructed using CRLF, "--", and the value of
        //# the "boundary" parameter.  The boundary is supplied as a "boundary"
        //# parameter to the multipart/form-data type.  As noted in Section 5.1
        //# of [RFC2046], the boundary delimiter MUST NOT appear inside any of
        //# the encapsulated parts, and it is often necessary to enclose the
        //# "boundary" parameter values in quotes in the Content-Type header
        //# field.
        format!("multipart/{}; boundary=\"{}\"", self.subtype, self.boundary)
    }

    #[cfg(any(not(target_arch = "wasm32"), test, feature = "__fuzz"))]
    pub(crate) fn validate(&self) -> Result<(), AioductError> {
        validate_boundary(&self.boundary)?;
        validate_token(&self.subtype, "multipart subtype")?;
        for part in &self.parts {
            if let Some(ct) = &part.content_type {
                validate_part_content_type(ct)?;
            }
            for (name, value) in &part.headers {
                validate_token(name, "multipart part header name")?;
                validate_header_value(value, "multipart part header value")?;
            }
        }
        Ok(())
    }

    fn buffered_encoded_len(&self) -> Option<usize> {
        let mut total: usize = 0;
        for part in &self.parts {
            let mut header_buf = BytesMut::new();
            write_part_headers(&mut header_buf, &self.boundary, part);
            total = total.checked_add(header_buf.len())?;
            if let PartBody::Buffered(data) = &part.body {
                total = total.checked_add(data.len())?;
            }
            total = total.checked_add(2)?; // trailing \r\n
        }
        // Closing delimiter: `--{boundary}--\r\n`
        total = total.checked_add(self.boundary.len())?.checked_add(6)?;
        Some(total)
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        let mut buf = self
            .buffered_encoded_len()
            .map_or_else(BytesMut::new, BytesMut::with_capacity);

        for part in &self.parts {
            write_part_headers(&mut buf, &self.boundary, part);
            if let PartBody::Buffered(data) = &part.body {
                buf.put_slice(data);
            }
            //= references/rfc/rfc2046.txt#section-5.1.1
            //# The boundary delimiter MUST occur at the beginning of a line, i.e.,
            //# following a CRLF, and the initial CRLF is considered to be attached
            //# to the boundary delimiter line rather than part of the preceding
            //# part.
            buf.put_slice(b"\r\n");
        }

        //= references/rfc/rfc2046.txt#section-5.1.1
        //# The boundary delimiter line following the last body part is a
        //# distinguished delimiter that indicates that no further body parts
        //# will follow.  Such a delimiter line is identical to the previous
        //# delimiter lines, with the addition of two more hyphens after the
        //# boundary parameter value.
        //
        //= references/rfc/rfc2046.txt#section-5.1.1
        //# transport-padding := *LWSP-char
        //#                      ; Composers MUST NOT generate
        //#                      ; non-zero length transport
        //#                      ; padding, but receivers MUST
        //#                      ; be able to handle padding
        //#                      ; added by message transports.
        buf.put_slice(b"--");
        buf.put_slice(self.boundary.as_bytes());
        buf.put_slice(b"--\r\n");
        buf.freeze()
    }

    pub(crate) fn into_streaming_body(self) -> StreamingBody<M> {
        let body = MultipartBody::new(self.boundary, self.parts);
        StreamingBody::from_box_body(M::box_multipart_body(body))
    }
}

mod streaming {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::{BufMut, Bytes, BytesMut};
    use http_body::Body;

    use super::{Part, PartBody, write_part_headers};
    use crate::body::StreamingBody;
    use crate::error::AioductError;
    use crate::mode::ExecutionMode;

    enum StreamState {
        NextPart,
        Body,
        Done,
    }

    pub struct MultipartBody<M: ExecutionMode> {
        boundary: String,
        parts: std::vec::IntoIter<Part<M>>,
        state: StreamState,
        current_body: Option<StreamingBody<M>>,
    }

    impl<M: ExecutionMode> MultipartBody<M> {
        pub(super) fn new(boundary: String, parts: Vec<Part<M>>) -> Self {
            Self {
                boundary,
                parts: parts.into_iter(),
                state: StreamState::NextPart,
                current_body: None,
            }
        }
    }

    impl<M: ExecutionMode> Unpin for MultipartBody<M> {}

    impl<M: ExecutionMode> Body for MultipartBody<M> {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            let this = &mut *self;
            loop {
                match this.state {
                    StreamState::NextPart => {
                        if let Some(part) = this.parts.next() {
                            let mut header_buf = BytesMut::new();
                            write_part_headers(&mut header_buf, &this.boundary, &part);

                            match part.body {
                                PartBody::Buffered(data) => {
                                    header_buf.put_slice(&data);
                                    header_buf.put_slice(b"\r\n");
                                    return Poll::Ready(Some(Ok(http_body::Frame::data(
                                        header_buf.freeze(),
                                    ))));
                                }
                                PartBody::Streaming(body) => {
                                    this.current_body = Some(body);
                                    this.state = StreamState::Body;
                                    return Poll::Ready(Some(Ok(http_body::Frame::data(
                                        header_buf.freeze(),
                                    ))));
                                }
                            }
                        } else {
                            this.state = StreamState::Done;
                            let mut trailer = BytesMut::with_capacity(this.boundary.len() + 6);
                            trailer.put_slice(b"--");
                            trailer.put_slice(this.boundary.as_bytes());
                            trailer.put_slice(b"--\r\n");
                            return Poll::Ready(Some(Ok(http_body::Frame::data(trailer.freeze()))));
                        }
                    }
                    StreamState::Body => {
                        if let Some(ref mut body) = this.current_body {
                            match Pin::new(body).poll_frame(cx) {
                                Poll::Ready(Some(Ok(frame))) => {
                                    if let Ok(data) = frame.into_data()
                                        && !data.is_empty()
                                    {
                                        return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
                                    }
                                    continue;
                                }
                                Poll::Ready(Some(Err(e))) => {
                                    this.state = StreamState::Done;
                                    return Poll::Ready(Some(Err(e)));
                                }
                                Poll::Ready(None) => {
                                    this.current_body = None;
                                    this.state = StreamState::NextPart;
                                    return Poll::Ready(Some(Ok(http_body::Frame::data(
                                        Bytes::from_static(b"\r\n"),
                                    ))));
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        } else {
                            this.state = StreamState::NextPart;
                        }
                    }
                    StreamState::Done => return Poll::Ready(None),
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            matches!(self.state, StreamState::Done)
        }

        fn size_hint(&self) -> http_body::SizeHint {
            if matches!(self.state, StreamState::Done) {
                http_body::SizeHint::with_exact(0)
            } else {
                http_body::SizeHint::new()
            }
        }
    }
}

pub(crate) use streaming::MultipartBody;

fn write_part_headers<M: ExecutionMode>(buf: &mut BytesMut, boundary: &str, part: &Part<M>) {
    //= references/rfc/rfc2046.txt#section-5.1.1
    //# transport-padding := *LWSP-char
    //#                      ; Composers MUST NOT generate
    //#                      ; non-zero length transport
    //#                      ; padding, but receivers MUST
    //#                      ; be able to handle padding
    //#                      ; added by message transports.
    buf.put_slice(b"--");
    buf.put_slice(boundary.as_bytes());
    buf.put_slice(b"\r\n");

    //= references/rfc/rfc7578.txt#section-4.2
    //# Each part MUST contain a Content-Disposition header field [RFC2183]
    //# where the disposition type is "form-data".  The Content-Disposition
    //# header field MUST also contain an additional parameter of "name"; the
    //# value of the "name" parameter is the original field name from the
    //# form (possibly encoded; see Section 5.1).
    let escaped_name = escape_quote(&part.name);
    buf.put_slice(b"Content-Disposition: form-data; name=\"");
    buf.put_slice(escaped_name.as_bytes());
    buf.put_slice(b"\"");
    if let Some(filename) = &part.filename {
        //= references/rfc/rfc7578.txt#section-4.2
        //# For form data that represents the content of a file, a name for the
        //# file SHOULD be supplied as well, by using a "filename" parameter of
        //# the Content-Disposition header field.
        //
        //= references/rfc/rfc7578.txt#section-4.2
        //# NOTE: The encoding method described in [RFC5987], which would add a
        //# "filename*" parameter to the Content-Disposition header field, MUST
        //# NOT be used.
        let escaped_filename = escape_quote(filename);
        buf.put_slice(b"; filename=\"");
        buf.put_slice(escaped_filename.as_bytes());
        buf.put_slice(b"\"");
    }
    buf.put_slice(b"\r\n");

    //= references/rfc/rfc7578.txt#section-4.4
    //# Each part MAY have an (optional) "Content-Type" header field, which
    //# defaults to "text/plain".  If the contents of a file are to be sent,
    //# the file data SHOULD be labeled with an appropriate media type, if
    //# known, or "application/octet-stream".
    //
    //= references/rfc/rfc7578.txt#section-4.7
    //# Senders SHOULD NOT generate any parts with a Content-Transfer-
    //# Encoding header field.
    if let Some(ct) = &part.content_type
        && validate_part_content_type(ct).is_ok()
    {
        buf.put_slice(b"Content-Type: ");
        buf.put_slice(ct.as_bytes());
        buf.put_slice(b"\r\n");
    }

    for (name, value) in &part.headers {
        if validate_token(name, "multipart part header name").is_ok()
            && validate_header_value(value, "multipart part header value").is_ok()
        {
            buf.put_slice(name.as_bytes());
            buf.put_slice(b": ");
            buf.put_slice(value.as_bytes());
            buf.put_slice(b"\r\n");
        }
    }

    buf.put_slice(b"\r\n");
}

/// Escape a `Content-Disposition` quoted-string parameter value (`name` /
/// `filename`).
///
/// Escapes `\` and `"` as RFC 9110 §5.6.4 `quoted-pair` sequences, and
/// percent-encodes `\r` (`%0D`), `\n` (`%0A`), and any other forbidden ASCII
/// control characters (`0x00..=0x08`, `0x0B..=0x0C`, `0x0E..=0x1F`, `0x7F`) so
/// parameter values can never inject CRLF or illegal header control bytes.
fn escape_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            c if (c as u32) < 0x20 && c != '\t' || c == '\x7f' => {
                let _ = write!(out, "%{:02X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_boundary(entropy: [u8; 16]) -> String {
    let r1 = u64::from_le_bytes([
        entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
        entropy[7],
    ]);
    let r2 = u64::from_le_bytes([
        entropy[8],
        entropy[9],
        entropy[10],
        entropy[11],
        entropy[12],
        entropy[13],
        entropy[14],
        entropy[15],
    ]);
    format!("----aioduct{r1:016x}{r2:016x}")
}

/// Validate a caller-supplied boundary against RFC 2046 §5.1.1 `bcharsnospace`.
///
/// `bcharsnospace = DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," /
/// "-" / "." / "/" / ":" / "=" / "?"`. A boundary is 1–70 of these
/// characters (we reject spaces, including the trailing-space form).
fn validate_boundary(boundary: &str) -> Result<(), AioductError> {
    //= references/rfc/rfc2046.txt#section-5.1.1
    //# The only mandatory global parameter for the "multipart" media type is
    //# the boundary parameter, which consists of 1 to 70 characters from a
    //# set of characters known to be very robust through mail gateways, and
    //# NOT ending with white space.
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(AioductError::InvalidHeader(format!(
            "multipart boundary must be 1-70 characters, got {}",
            boundary.len()
        )));
    }
    for c in boundary.chars() {
        let ok = c.is_ascii_alphanumeric()
            || matches!(
                c,
                '\'' | '(' | ')' | '+' | '_' | ',' | '-' | '.' | '/' | ':' | '=' | '?'
            );
        if !ok {
            return Err(AioductError::InvalidHeader(format!(
                "invalid character {c:?} in multipart boundary"
            )));
        }
    }
    Ok(())
}

/// Validate an RFC 9110 §5.6.2 token (used for multipart subtype and part
/// header field names).
fn validate_token(token: &str, context: &str) -> Result<(), AioductError> {
    if token.is_empty() {
        return Err(AioductError::InvalidHeader(format!(
            "{context} must not be empty"
        )));
    }
    for c in token.chars() {
        let ok = c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '.'
                    | '^'
                    | '_'
                    | '`'
                    | '|'
                    | '~'
            );
        if !ok {
            return Err(AioductError::InvalidHeader(format!(
                "invalid character {c:?} in {context}"
            )));
        }
    }
    Ok(())
}

/// Validate an RFC 9110 §5.5 header field value (forbids CR, LF, NUL, DEL, and
/// other C0 control bytes except HTAB).
fn validate_header_value(value: &str, context: &str) -> Result<(), AioductError> {
    for &b in value.as_bytes() {
        let ok = b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80;
        if !ok {
            return Err(AioductError::InvalidHeader(format!(
                "invalid control byte 0x{b:02X} in {context}"
            )));
        }
    }
    Ok(())
}

/// Validate a part's `Content-Type` header value (non-empty and free of
/// forbidden control bytes).
fn validate_part_content_type(ct: &str) -> Result<(), AioductError> {
    if ct.trim_matches([' ', '\t']).is_empty() {
        return Err(AioductError::InvalidHeader(
            "multipart part Content-Type must not be empty".into(),
        ));
    }
    validate_header_value(ct, "multipart part Content-Type")
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use bytes::{BufMut, Bytes, BytesMut};
    use http_body::Body;

    use super::{
        Multipart, Part, escape_quote, validate_boundary, validate_header_value,
        validate_part_content_type, validate_token,
    };
    use crate::body::StreamingBody;
    use crate::error::AioductError;

    struct ChunkListBody {
        chunks: std::vec::IntoIter<Bytes>,
    }

    impl Body for ChunkListBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>> {
            match self.chunks.next() {
                Some(chunk) => Poll::Ready(Some(Ok(http_body::Frame::data(chunk)))),
                None => Poll::Ready(None),
            }
        }
    }

    pub fn stream_part_from_chunks(name: String, chunks: Vec<Bytes>) -> Part {
        let body = StreamingBody::new(ChunkListBody {
            chunks: chunks.into_iter(),
        });
        Part::stream(name, body)
    }

    pub fn validate(multipart: &Multipart) -> Result<(), AioductError> {
        multipart.validate()
    }

    pub fn buffered_encoded_len(multipart: &Multipart) -> Option<usize> {
        multipart.buffered_encoded_len()
    }

    pub fn into_bytes(multipart: Multipart) -> Bytes {
        multipart.into_bytes()
    }

    /// Drain a synchronously-ready streaming multipart body (composed of
    /// buffered parts and/or immediately-ready streaming parts) to bytes.
    pub fn into_streaming_bytes(multipart: Multipart) -> Result<Bytes, AioductError> {
        let mut body = multipart.into_streaming_body();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = BytesMut::new();
        loop {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        out.put_slice(&data);
                    }
                }
                Poll::Ready(Some(Err(err))) => return Err(err),
                Poll::Ready(None) => return Ok(out.freeze()),
                Poll::Pending => {
                    return Err(AioductError::Internal {
                        message: "unexpected Pending in synchronous multipart fuzz harness",
                    });
                }
            }
        }
    }

    pub fn new_deterministic(entropy: [u8; 16]) -> Multipart {
        Multipart::empty_with_entropy(entropy)
    }

    pub fn escape_disposition_param(input: &str) -> String {
        escape_quote(input)
    }

    pub fn check_boundary(boundary: &str) -> bool {
        validate_boundary(boundary).is_ok()
    }

    pub fn check_token(token: &str) -> bool {
        validate_token(token, "fuzz token").is_ok()
    }

    pub fn check_header_value(value: &str) -> bool {
        validate_header_value(value, "fuzz header value").is_ok()
    }

    pub fn check_part_content_type(ct: &str) -> bool {
        validate_part_content_type(ct).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_boundary(ct: &str) -> &str {
        let raw = ct.split("boundary=").nth(1).unwrap();
        raw.trim_matches('"')
    }

    #[test]
    fn content_type_format() {
        let mp = Multipart::new();
        let ct = mp.content_type();
        assert!(ct.starts_with("multipart/form-data; boundary="));
    }

    #[test]
    fn generated_boundary_is_rfc_2046_safe() {
        fn is_boundary_char(byte: u8) -> bool {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b'_'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                )
        }

        for _ in 0..128 {
            let mp = Multipart::new();
            let boundary = mp.boundary();

            assert!(!boundary.is_empty(), "multipart boundary must not be empty");
            assert!(
                boundary.len() <= 70,
                "multipart boundary must be at most 70 bytes, got {} for {boundary:?}",
                boundary.len()
            );
            assert!(
                boundary.bytes().all(is_boundary_char),
                "multipart boundary contains an unsafe RFC 2046 character: {boundary:?}"
            );
        }
    }

    //= references/rfc/rfc7578.txt#section-4.1
    //= type=test
    //# As with other multipart types, the parts are delimited with a
    //# boundary delimiter, constructed using CRLF, "--", and the value of
    //# the "boundary" parameter.  The boundary is supplied as a "boundary"
    //# parameter to the multipart/form-data type.  As noted in Section 5.1
    //# of [RFC2046], the boundary delimiter MUST NOT appear inside any of
    //# the encapsulated parts, and it is often necessary to enclose the
    //# "boundary" parameter values in quotes in the Content-Type header
    //# field.
    //
    //= references/rfc/rfc2046.txt#section-5.1.1
    //= type=test
    //# The boundary delimiter MUST occur at the beginning of a line, i.e.,
    //# following a CRLF, and the initial CRLF is considered to be attached
    //# to the boundary delimiter line rather than part of the preceding
    //# part.
    //
    //= references/rfc/rfc2046.txt#section-5.1.1
    //= type=test
    //# The boundary delimiter line following the last body part is a
    //# distinguished delimiter that indicates that no further body parts
    //# will follow.  Such a delimiter line is identical to the previous
    //# delimiter lines, with the addition of two more hyphens after the
    //# boundary parameter value.
    //
    //= references/rfc/rfc2046.txt#section-5.1.1
    //= type=test
    //# transport-padding := *LWSP-char
    //#                      ; Composers MUST NOT generate
    //#                      ; non-zero length transport
    //#                      ; padding, but receivers MUST
    //#                      ; be able to handle padding
    //#                      ; added by message transports.
    #[test]
    fn content_type_boundary_matches_body_delimiter() {
        let mp = Multipart::new().text("name", "value");
        let boundary = extract_boundary(&mp.content_type()).to_owned();
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.starts_with(&format!("--{boundary}\r\n")));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
        assert!(!body.contains("----aioduct<boundary>"));
    }

    #[test]
    fn with_boundary_sets_custom_boundary() {
        let mp = Multipart::new()
            .with_boundary("WebKitFormBoundary7MA4YWxkTrZu0gW")
            .unwrap()
            .text("name", "value");
        assert_eq!(mp.boundary(), "WebKitFormBoundary7MA4YWxkTrZu0gW");
        let ct = mp.content_type();
        assert_eq!(
            ct,
            "multipart/form-data; boundary=\"WebKitFormBoundary7MA4YWxkTrZu0gW\""
        );
        let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
        assert!(body.starts_with("--WebKitFormBoundary7MA4YWxkTrZu0gW\r\n"));
        assert!(body.ends_with("--WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"));
    }

    #[test]
    fn with_boundary_rejects_invalid() {
        // space is not in bcharsnospace
        assert!(Multipart::new().with_boundary("has space").is_err());
        // empty
        assert!(Multipart::new().with_boundary("").is_err());
        // too long (> 70)
        assert!(Multipart::new().with_boundary("a".repeat(71)).is_err());
        // disallowed char
        assert!(Multipart::new().with_boundary("bad@boundary").is_err());
    }

    #[test]
    fn subtype_changes_content_type() {
        let mp = Multipart::new().subtype("mixed").unwrap();
        assert!(mp.content_type().starts_with("multipart/mixed; boundary="));

        let mp = Multipart::new().subtype("related").unwrap();
        assert!(
            mp.content_type()
                .starts_with("multipart/related; boundary=")
        );
    }

    #[test]
    fn subtype_rejects_invalid() {
        assert!(Multipart::new().subtype("").is_err());
        assert!(Multipart::new().subtype("has space").is_err());
        assert!(Multipart::new().subtype("bad/slash").is_err());
        // Header-injection-relevant chars must be rejected: `=` and `;` would
        // let a subtype smuggle extra Content-Type parameters.
        assert!(
            Multipart::new()
                .subtype("form-data; boundary=evil")
                .is_err()
        );
        assert!(Multipart::new().subtype("a=b").is_err());
    }

    #[test]
    fn with_boundary_accepts_allowed_specials_and_max_length() {
        // An allowed bcharsnospace special set, plus an exactly-70-char boundary.
        assert!(Multipart::new().with_boundary("a'()+_,-./:=?b").is_ok());
        assert!(Multipart::new().with_boundary("a".repeat(70)).is_ok());
    }

    #[test]
    fn custom_boundary_used_by_streaming_path() {
        // The streaming path reuses `self.boundary`; a dedicated wire assertion
        // through `into_streaming_body` lives in the `streaming_tests` module
        // (gated on the tokio feature). This test pins the buffered framing.
        let mp = Multipart::new()
            .with_boundary("CustomStreamBoundary123")
            .unwrap()
            .text("field", "v");
        let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
        assert!(body.starts_with("--CustomStreamBoundary123\r\n"));
        assert!(body.ends_with("--CustomStreamBoundary123--\r\n"));
    }

    #[test]
    fn subtype_does_not_leak_into_body() {
        let mp = Multipart::new().subtype("mixed").unwrap().text("k", "v");
        let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
        // The subtype belongs only in the Content-Type header, never the body.
        assert!(!body.contains("mixed"));
    }

    #[test]
    fn default_subtype_is_form_data() {
        assert!(
            Multipart::new()
                .content_type()
                .starts_with("multipart/form-data; ")
        );
    }

    #[test]
    fn has_streaming_parts_false_for_buffered() {
        let mp = Multipart::new().text("field", "value");
        assert!(!mp.has_streaming_parts());
    }

    #[test]
    fn has_streaming_parts_true_for_stream() {
        let body = StreamingBody::empty();
        let mp = Multipart::new().part(Part::stream("f", body));
        assert!(mp.has_streaming_parts());
    }

    //= references/rfc/rfc7578.txt#section-4.2
    //= type=test
    //# Each part MUST contain a Content-Disposition header field [RFC2183]
    //# where the disposition type is "form-data".  The Content-Disposition
    //# header field MUST also contain an additional parameter of "name"; the
    //# value of the "name" parameter is the original field name from the
    //# form (possibly encoded; see Section 5.1).
    //
    //= references/rfc/rfc7578.txt#section-4.7
    //= type=test
    //# Senders SHOULD NOT generate any parts with a Content-Transfer-
    //# Encoding header field.
    #[test]
    fn into_bytes_text_field() {
        let mp = Multipart::new().text("name", "value");
        let boundary = extract_boundary(&mp.content_type()).to_owned();
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains(&format!("--{boundary}\r\n")));
        assert!(body.contains("Content-Disposition: form-data; name=\"name\"\r\n"));
        assert!(
            !body
                .to_ascii_lowercase()
                .contains("content-transfer-encoding")
        );
        assert!(body.contains("\r\nvalue\r\n"));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    }

    //= references/rfc/rfc7578.txt#section-4.2
    //= type=test
    //# For form data that represents the content of a file, a name for the
    //# file SHOULD be supplied as well, by using a "filename" parameter of
    //# the Content-Disposition header field.
    //
    //= references/rfc/rfc7578.txt#section-4.4
    //= type=test
    //# Each part MAY have an (optional) "Content-Type" header field, which
    //# defaults to "text/plain".  If the contents of a file are to be sent,
    //# the file data SHOULD be labeled with an appropriate media type, if
    //# known, or "application/octet-stream".
    #[test]
    fn into_bytes_file_part() {
        let mp = Multipart::new().file("upload", "test.txt", "text/plain", b"contents".to_vec());
        let boundary = extract_boundary(&mp.content_type()).to_owned();
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains("filename=\"test.txt\""));
        assert!(body.contains("Content-Type: text/plain\r\n"));
        assert!(
            !body
                .to_ascii_lowercase()
                .contains("content-transfer-encoding")
        );
        assert!(body.contains("contents"));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn into_bytes_no_filename_with_content_type() {
        let part = Part::text("f", "v").mime_str("application/json");
        let mp = Multipart::new().part(part);
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains("name=\"f\""));
        assert!(!body.contains("filename="));
        assert!(body.contains("Content-Type: application/json\r\n"));
    }

    #[test]
    fn into_bytes_filename_without_content_type() {
        let part = Part::text("f", "v").file_name("data.bin");
        let mp = Multipart::new().part(part);
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains("filename=\"data.bin\""));
        assert!(!body.contains("Content-Type:"));
    }

    #[test]
    fn into_bytes_no_filename_no_content_type() {
        let mp = Multipart::new().text("plain", "hi");
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains("name=\"plain\""));
        assert!(!body.contains("filename="));
        assert!(!body.contains("Content-Type:"));
    }

    #[test]
    fn into_bytes_custom_headers() {
        let part = Part::text("f", "v").header("X-Custom", "test-value");
        let mp = Multipart::new().part(part);
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(body.contains("X-Custom: test-value\r\n"));
    }

    #[test]
    fn into_bytes_multiple_parts() {
        let mp = Multipart::new().text("a", "1").text("b", "2").file(
            "c",
            "c.txt",
            "text/plain",
            b"3".to_vec(),
        );
        let boundary = extract_boundary(&mp.content_type()).to_owned();
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        let boundary_count = body.matches(&format!("--{boundary}\r\n")).count();
        assert_eq!(boundary_count, 3);
        assert!(body.contains(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn default_creates_empty() {
        let mp = Multipart::default();
        assert!(!mp.has_streaming_parts());
        let bytes = mp.into_bytes();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn multipart_debug_impl() {
        let mp = Multipart::new();
        let debug = format!("{:?}", mp);
        assert!(
            debug.contains("Multipart"),
            "Debug should contain struct name"
        );
    }

    #[test]
    fn part_debug_impl() {
        let part = Part::text("my_field", "some value");
        let debug = format!("{:?}", part);
        assert!(debug.contains("Part"), "Debug should contain struct name");
        assert!(
            debug.contains("my_field"),
            "Debug should contain the field name"
        );
    }

    #[test]
    fn part_bytes_creates_buffered() {
        let part = Part::bytes("data", b"hello".to_vec());
        assert!(!part.is_streaming());
        assert_eq!(part.name, "data");
    }

    #[test]
    fn part_stream_creates_streaming() {
        let body = StreamingBody::empty();
        let part = Part::stream("s", body);
        assert!(part.is_streaming());
        assert_eq!(part.name, "s");
    }

    #[test]
    fn part_builder_methods() {
        let part = Part::text("f", "v")
            .file_name("name.txt")
            .mime_str("text/plain")
            .header("X-A", "1");
        assert_eq!(part.filename.as_deref(), Some("name.txt"));
        assert_eq!(part.content_type.as_deref(), Some("text/plain"));
        assert_eq!(part.headers.len(), 1);
    }

    #[test]
    fn into_bytes_skips_streaming_parts() {
        let data = bytes::Bytes::from("streamed data that should be absent");
        let stream_body = StreamingBody::new(http_body_util::Full::new(data));
        let part = Part::stream("field", stream_body);
        let mp = Multipart::new().part(part);
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(
            !body.contains("streamed data that should be absent"),
            "streaming part body data must not appear in into_bytes() output, found:\n{body}"
        );
        // Headers for the streaming part should still appear.
        assert!(
            body.contains("name=\"field\""),
            "streaming part headers should appear"
        );
    }

    #[test]
    fn field_name_with_special_chars() {
        let mp = Multipart::new().text("na me", "value");
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        // The space in the field name should appear literally, not percent-encoded.
        assert!(
            body.contains("name=\"na me\""),
            "field name with space should appear with space intact in Content-Disposition, found:\n{body}"
        );
        assert!(
            !body.contains("na%20me"),
            "field name should not be percent-encoded"
        );
    }

    #[test]
    fn file_name_escape_quote() {
        // Input: file\"name.txt (contains a backslash and a literal quote character)
        let input = "file\\\"name.txt";
        let escaped = escape_quote(input);
        // After escape_quote: backslash -> \\, quote -> \"
        assert_eq!(escaped, "file\\\\\\\"name.txt");

        let part = Part::text("f", "v").file_name(input);
        let mp = Multipart::new().part(part);
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        // The escaped filename should appear in the serialized output.
        assert!(
            body.contains(&format!("filename=\"{}\"", escaped)),
            "escaped filename should appear in serialized output, found:\n{body}"
        );
    }

    //= references/rfc/rfc7578.txt#section-4.3
    //= type=test
    //# To match widely deployed implementations, multiple files MUST be sent
    //# by supplying each file in a separate part but all with the same
    //# "name" parameter.
    //
    //= references/rfc/rfc7578.txt#section-5.2
    //= type=test
    //# Form parts with identical field names MUST NOT be
    //# coalesced.
    #[test]
    fn duplicate_field_names_both_appear() {
        let mp = Multipart::new()
            .text("dup", "val1")
            .text("dup", "val2")
            .file("files", "first.txt", "text/plain", b"one".to_vec())
            .file("files", "second.txt", "text/plain", b"two".to_vec());
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        let pos1 = body.find("val1").expect("first duplicate value");
        let pos2 = body.find("val2").expect("second duplicate value");
        assert!(pos1 < pos2, "duplicate fields must preserve order:\n{body}");
        assert_eq!(body.matches("name=\"dup\"").count(), 2);
        assert_eq!(body.matches("name=\"files\"").count(), 2);
        assert!(body.contains("filename=\"first.txt\""));
        assert!(body.contains("filename=\"second.txt\""));
    }

    #[test]
    fn content_type_always_form_data() {
        let mp = Multipart::new().text("k", "v");
        let ct = mp.content_type();
        assert!(
            ct.starts_with("multipart/form-data"),
            "content_type() must start with multipart/form-data, got: {ct}"
        );
    }

    //= references/rfc/rfc2046.txt#section-5.1.1
    //= type=test
    //# The only mandatory global parameter for the "multipart" media type is
    //# the boundary parameter, which consists of 1 to 70 characters from a
    //# set of characters known to be very robust through mail gateways, and
    //# NOT ending with white space.
    #[test]
    fn with_boundary_rejects_crlf_quotes_controls_trailing_space_and_non_ascii() {
        for bad in [
            "",
            " ",
            "abc ",
            " abc",
            "a b",
            "a\tb",
            "a\r\nb",
            "a\nb",
            "a\rb",
            "a\"b",
            "a\\b",
            "a;b",
            "a\0b",
            "a\x7fb",
            "café",
            "boundary🎉",
            &"x".repeat(71),
        ] {
            assert!(
                Multipart::new().with_boundary(bad).is_err(),
                "boundary {bad:?} must be rejected per RFC 2046 §5.1.1"
            );
        }
    }

    #[test]
    fn with_boundary_accepts_single_char_and_all_bcharsnospace() {
        assert!(Multipart::new().with_boundary("a").is_ok());
        assert!(Multipart::new().with_boundary("09AZaz'()+_,-./:=?").is_ok());
        assert!(Multipart::new().with_boundary("z".repeat(70)).is_ok());
    }

    #[test]
    fn subtype_rejects_crlf_controls_and_non_ascii() {
        for bad in [
            "",
            "form\r\ndata",
            "form\ndata",
            "form\0data",
            "form\x7fdata",
            "form\"data",
            "form\\data",
            "form(data)",
            "café",
        ] {
            assert!(
                Multipart::new().subtype(bad).is_err(),
                "subtype {bad:?} must be rejected per RFC 9110 §5.6.2"
            );
        }
        assert!(Multipart::new().subtype("!#$%&'*+-.^_`|~09AZaz").is_ok());
    }

    //= references/rfc/rfc7578.txt#section-4.2
    //= type=test
    //# NOTE: The encoding method described in [RFC5987], which would add a
    //# "filename*" parameter to the Content-Disposition header field, MUST
    //# NOT be used.
    #[test]
    fn content_disposition_escapes_crlf_quotes_backslashes_and_controls() {
        let evil_name = "field\"\r\nX-Injected: yes\r\n\r\nbody\\";
        let evil_file = "a\r\nb\nc\rd\0e\x1ff\x7fg\"h\\i\tj café.txt";
        let mp = Multipart::new()
            .with_boundary("B1")
            .unwrap()
            .part(Part::text(evil_name, "payload").file_name(evil_file));

        assert!(mp.validate().is_ok());
        let bytes = mp.into_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(
            !body.contains("\r\nX-Injected:"),
            "CRLF in name must not inject a header line:\n{body}"
        );
        assert!(
            !body.contains("filename*="),
            "RFC 5987 filename* parameter must not be emitted:\n{body}"
        );
        assert!(body.contains(
            "Content-Disposition: form-data; \
             name=\"field\\\"%0D%0AX-Injected: yes%0D%0A%0D%0Abody\\\\\"; \
             filename=\"a%0D%0Ab%0Ac%0Dd%00e%1Ff%7Fg\\\"h\\\\i\tj café.txt\"\r\n"
        ));
        // Header block must contain exactly one Content-Disposition line before \r\n\r\n.
        let header_end = body.find("\r\n\r\n").unwrap();
        let headers = &body[..header_end];
        assert_eq!(headers.matches("\r\n").count(), 1);
    }

    #[test]
    fn validate_rejects_crlf_and_invalid_part_headers_and_mime_str() {
        // Invalid mime_str (CRLF injection, empty, whitespace-only, NUL, DEL)
        for bad_mime in [
            "",
            "   \t  ",
            "text/plain\r\nX-Injected: 1",
            "text/plain\nX-Injected: 1",
            "text/plain\rX-Injected: 1",
            "text/plain\0evil",
            "text/plain\x7fevil",
        ] {
            let mp = Multipart::new().part(Part::text("f", "v").mime_str(bad_mime));
            assert!(
                mp.validate().is_err(),
                "mime_str {bad_mime:?} must fail validation"
            );
            // Defense in depth: even direct into_bytes() must never inject a header line.
            let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
            assert!(!body.contains("X-Injected"));
            assert!(!body.contains("Content-Type:"));
        }

        // Invalid custom header names
        for bad_name in [
            "",
            "X-Bad Name",
            "X-Bad:Name",
            "X-Bad\r\nEvil",
            "X-Bad\nEvil",
            "X-Bad\0",
            "X-Café",
        ] {
            let mp = Multipart::new().part(Part::text("f", "v").header(bad_name, "ok"));
            assert!(
                mp.validate().is_err(),
                "part header name {bad_name:?} must fail validation"
            );
            let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
            assert!(!body.contains("Evil"));
            assert!(!body.contains(": ok"));
        }

        // Invalid custom header values
        for bad_val in [
            "val\r\nX-Injected: 1",
            "val\nX-Injected: 1",
            "val\rX-Injected: 1",
            "val\0null",
            "val\x1fctl",
            "val\x7fdel",
        ] {
            let mp = Multipart::new().part(Part::text("f", "v").header("X-Custom", bad_val));
            assert!(
                mp.validate().is_err(),
                "part header value {bad_val:?} must fail validation"
            );
            let body = String::from_utf8(mp.into_bytes().to_vec()).unwrap();
            assert!(!body.contains("X-Injected"));
            assert!(!body.contains("X-Custom:"));
        }

        // Valid edge cases: empty custom header value and HTAB are valid RFC 9110 §5.5 field-value
        let valid_mp = Multipart::new().part(
            Part::text("f", "v")
                .mime_str("text/plain; charset=utf-8")
                .header("X-Empty", "")
                .header("X-Tab", "a\tb"),
        );
        assert!(valid_mp.validate().is_ok());
        let body = String::from_utf8(valid_mp.into_bytes().to_vec()).unwrap();
        assert!(body.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(body.contains("X-Empty: \r\n"));
        assert!(body.contains("X-Tab: a\tb\r\n"));
    }

    #[test]
    fn encoded_length_exactness_for_empty_binary_and_large_parts() {
        // Empty form
        let empty = Multipart::new().with_boundary("EMPTY").unwrap();
        let expected_empty_len = empty.buffered_encoded_len().unwrap();
        let empty_bytes = empty.into_bytes();
        assert_eq!(empty_bytes.as_ref(), b"--EMPTY--\r\n");
        assert_eq!(empty_bytes.len(), expected_empty_len);

        // Empty part value
        let empty_part = Multipart::new()
            .with_boundary("B")
            .unwrap()
            .text("empty", "");
        let expected_len = empty_part.buffered_encoded_len().unwrap();
        let bytes = empty_part.into_bytes();
        assert_eq!(
            bytes.as_ref(),
            b"--B\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n--B--\r\n"
        );
        assert_eq!(bytes.len(), expected_len);

        // Large binary payload containing NULs, 0xFF, CRLFs, and partial boundary text
        let mut binary = Vec::with_capacity(256 * 1024);
        binary.extend_from_slice(b"\x00\xff\r\n--NOT_THE_BOUNDARY\r\n\xfe\x01");
        while binary.len() < 256 * 1024 {
            let chunk = (binary.len() % 251) as u8;
            binary.push(chunk);
        }
        let mp = Multipart::new()
            .with_boundary("BIN_BOUNDARY_123")
            .unwrap()
            .file(
                "bin",
                "blob.bin",
                "application/octet-stream",
                binary.clone(),
            )
            .text("tail", "done");
        let expected_bin_len = mp.buffered_encoded_len().unwrap();
        let encoded = mp.into_bytes();
        assert_eq!(encoded.len(), expected_bin_len);
        assert!(
            encoded
                .windows(binary.len())
                .any(|w| w == binary.as_slice())
        );
        assert!(encoded.ends_with(b"\r\ndone\r\n--BIN_BOUNDARY_123--\r\n"));
    }

    #[test]
    fn empty_with_entropy_formats_deterministic_rfc2046_boundary() {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&0x0123_4567_89ab_cdef_u64.to_le_bytes());
        bytes[8..].copy_from_slice(&0xfedc_ba98_7654_3210_u64.to_le_bytes());

        let send_mp = Multipart::<SendMode>::empty_with_entropy(bytes);
        let local_mp = Multipart::<LocalMode>::empty_with_entropy(bytes);
        assert_eq!(
            send_mp.boundary(),
            "----aioduct0123456789abcdeffedcba9876543210"
        );
        assert_eq!(send_mp.boundary(), local_mp.boundary());
        assert!(send_mp.validate().is_ok());
    }

    #[test]
    fn default_boundary_uses_entropy_hook_and_falls_back_cleanly_on_os_error() {
        use std::sync::{Arc, Mutex};

        use crate::core::entropy::SplitMix64;

        let rng = Arc::new(Mutex::new(SplitMix64::new(0xCAFE_BABE)));
        let rng_for_hook = Arc::clone(&rng);
        let _guard = crate::entropy::install_test_entropy(Arc::new(move |dest| {
            rng_for_hook.lock().unwrap().fill_bytes(dest);
            Ok(())
        }));

        let mut expected = SplitMix64::new(0xCAFE_BABE);
        let expected_send = format_boundary(expected.next_array::<16>());
        let expected_local = format_boundary(expected.next_array::<16>());

        let send_mp = Multipart::new();
        let local_mp = Multipart::local();
        assert_eq!(send_mp.boundary(), expected_send);
        assert_eq!(local_mp.boundary(), expected_local);

        // When OS entropy fails, standalone Multipart stays infallible and
        // produces distinct valid boundaries via the non-crypto fallback.
        let _fail_guard = crate::entropy::install_test_entropy(Arc::new(|_dest| {
            Err(AioductError::Entropy {
                os_code: Some(38),
                message: "enosys".to_owned(),
            })
        }));
        let fb1 = Multipart::new();
        let fb2 = Multipart::local();
        assert!(fb1.validate().is_ok());
        assert!(fb2.validate().is_ok());
        assert_ne!(fb1.boundary(), fb2.boundary());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn default_boundary_integrates_with_fake_runtime_virtual_entropy() {
        use crate::core::entropy::SplitMix64;
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            rt.set_entropy_seed(0xBEEF_CAFE);
            let mut expected = SplitMix64::new(0xBEEF_CAFE);
            let expected_send = format_boundary(expected.next_array::<16>());
            let expected_local = format_boundary(expected.next_array::<16>());

            let send_mp = Multipart::new();
            let local_mp = Multipart::local();
            assert_eq!(send_mp.boundary(), expected_send);
            assert_eq!(local_mp.boundary(), expected_local);
            assert_eq!(rt.entropy_reads(), 2);
        });
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod streaming_tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body::Body;
    use http_body_util::BodyExt as _;

    use super::*;

    fn collect_streaming(mp: Multipart) -> String {
        crate::runtime::fake::block_on(async {
            let body = mp.into_streaming_body();
            let collected = body.collect().await.unwrap().to_bytes();
            String::from_utf8(collected.to_vec()).unwrap()
        })
    }

    #[test]
    fn streaming_buffered_text_field() {
        let mp = Multipart::new().text("name", "value");
        let boundary = mp
            .content_type()
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"')
            .to_owned();
        let body = collect_streaming(mp);

        assert!(body.contains(&format!("--{boundary}\r\n")));
        assert!(body.contains("Content-Disposition: form-data; name=\"name\"\r\n"));
        assert!(body.contains("value\r\n"));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn streaming_honors_custom_boundary() {
        let stream_body =
            StreamingBody::new(http_body_util::Full::new(Bytes::from("streamed-value")));
        let mp = Multipart::new()
            .with_boundary("CustomStreamBoundary123")
            .unwrap()
            .part(Part::stream("field", stream_body));
        assert!(mp.has_streaming_parts());

        let body = collect_streaming(mp);
        assert!(body.starts_with("--CustomStreamBoundary123\r\n"));
        assert!(body.ends_with("--CustomStreamBoundary123--\r\n"));
        assert!(body.contains("streamed-value"));
    }

    #[test]
    fn streaming_file_part_with_filename_and_content_type() {
        let mp = Multipart::new().file("upload", "test.txt", "text/plain", b"contents".to_vec());
        let body = collect_streaming(mp);

        assert!(body.contains("filename=\"test.txt\""));
        assert!(body.contains("Content-Type: text/plain\r\n"));
        assert!(body.contains("contents"));
    }

    #[test]
    fn streaming_filename_without_content_type() {
        let part = Part::text("f", "v").file_name("data.bin");
        let mp = Multipart::new().part(part);
        let body = collect_streaming(mp);

        assert!(body.contains("filename=\"data.bin\""));
        assert!(!body.contains("Content-Type:"));
    }

    #[test]
    fn streaming_content_type_without_filename() {
        let part = Part::text("f", "v").mime_str("application/json");
        let mp = Multipart::new().part(part);
        let body = collect_streaming(mp);

        assert!(body.contains("name=\"f\""));
        assert!(!body.contains("filename="));
        assert!(body.contains("Content-Type: application/json\r\n"));
    }

    #[test]
    fn streaming_no_filename_no_content_type() {
        let mp = Multipart::new().text("plain", "hi");
        let body = collect_streaming(mp);

        assert!(body.contains("name=\"plain\""));
        assert!(!body.contains("filename="));
        assert!(!body.contains("Content-Type:"));
    }

    #[test]
    fn streaming_custom_headers() {
        let part = Part::text("f", "v").header("X-Custom", "test-value");
        let mp = Multipart::new().part(part);
        let body = collect_streaming(mp);

        assert!(body.contains("X-Custom: test-value\r\n"));
    }

    #[test]
    fn streaming_multiple_buffered_parts() {
        let mp = Multipart::new().text("a", "1").text("b", "2").file(
            "c",
            "c.txt",
            "text/plain",
            b"3".to_vec(),
        );
        let boundary = mp
            .content_type()
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"')
            .to_owned();
        let body = collect_streaming(mp);

        let boundary_count = body.matches(&format!("--{boundary}\r\n")).count();
        assert_eq!(boundary_count, 3);
        assert!(body.contains(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn streaming_with_stream_body() {
        let data = bytes::Bytes::from("streamed data");
        let stream_body = StreamingBody::new(http_body_util::Full::new(data));

        let part = Part::stream("file", stream_body)
            .file_name("stream.bin")
            .mime_str("application/octet-stream");
        let mp = Multipart::new().part(part);
        let body = collect_streaming(mp);

        assert!(body.contains("filename=\"stream.bin\""));
        assert!(body.contains("Content-Type: application/octet-stream\r\n"));
        assert!(body.contains("streamed data"));
    }

    #[test]
    fn streaming_mixed_buffered_and_stream() {
        let stream_body = StreamingBody::new(http_body_util::Full::new(bytes::Bytes::from(
            "stream content",
        )));

        let mp = Multipart::new()
            .text("text_field", "text_value")
            .part(Part::stream("stream_field", stream_body).file_name("f.bin"));
        let boundary = mp
            .content_type()
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"')
            .to_owned();
        let body = collect_streaming(mp);

        assert!(body.contains("text_value"));
        assert!(body.contains("stream content"));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn streaming_empty_multipart() {
        let mp = Multipart::new();
        let boundary = mp
            .content_type()
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"')
            .to_owned();
        let body = collect_streaming(mp);

        assert_eq!(body, format!("--{boundary}--\r\n"));
    }

    #[test]
    fn streaming_body_with_trailers_frame() {
        // Test the path where a streaming body returns a non-data frame (trailers).
        // The stream should skip it (continue) and eventually get the body data.
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct TrailerThenDataBody {
            sent_trailer: bool,
            sent_data: bool,
        }

        impl http_body::Body for TrailerThenDataBody {
            type Data = bytes::Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
                if !self.sent_trailer {
                    self.sent_trailer = true;
                    // Return a trailers frame (not data) - this triggers the `continue` path
                    let mut map = http::HeaderMap::new();
                    map.insert("x-trailer", http::HeaderValue::from_static("value"));
                    Poll::Ready(Some(Ok(hyper::body::Frame::trailers(map))))
                } else if !self.sent_data {
                    self.sent_data = true;
                    Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes::Bytes::from(
                        "actual data",
                    )))))
                } else {
                    Poll::Ready(None)
                }
            }
        }

        let body = StreamingBody::new(TrailerThenDataBody {
            sent_trailer: false,
            sent_data: false,
        });

        let part = Part::stream("field", body);
        let mp = Multipart::new().part(part);
        let body_out = collect_streaming(mp);

        assert!(
            body_out.contains("actual data"),
            "should contain the actual data after skipping trailer frame"
        );
    }

    #[test]
    fn streaming_error_propagation() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ErrorBody;
        impl http_body::Body for ErrorBody {
            type Data = bytes::Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(Some(Err(crate::error::AioductError::BodyStream {
                    message: "test error".into(),
                })))
            }
        }

        let error_body = StreamingBody::new(ErrorBody);
        let part = Part::stream("err", error_body);
        let mp = Multipart::new().part(part);
        let body = mp.into_streaming_body();

        let result = crate::runtime::fake::block_on(body.collect());
        assert!(result.is_err());
    }

    #[test]
    fn streaming_and_buffered_outputs_are_byte_identical_with_binary_and_escapes() {
        let binary = Bytes::from_static(b"\x00\x01\x02\r\n\xff\xfehello");
        let build = || {
            Multipart::new()
                .with_boundary("ExactMatchBoundary-42")
                .unwrap()
                .part(
                    Part::bytes("f\"\r\n1", binary.clone())
                        .file_name("bin\r\n\"\\.dat")
                        .mime_str("application/octet-stream")
                        .header("X-Meta", "ok"),
                )
                .text("second", "plain")
        };

        let buffered = build().into_bytes();
        let streamed = crate::runtime::fake::block_on(build().into_streaming_body().collect())
            .unwrap()
            .to_bytes();
        assert_eq!(buffered, streamed);
    }

    #[test]
    fn streaming_skips_empty_data_frames_and_preserves_error_variant() {
        struct EmptyThenDataBody {
            step: u8,
        }

        impl Body for EmptyThenDataBody {
            type Data = Bytes;
            type Error = AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
                self.step += 1;
                match self.step {
                    1 => Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::new())))),
                    2 => Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
                        b"chunk",
                    ))))),
                    3 => Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::new())))),
                    _ => Poll::Ready(None),
                }
            }
        }

        crate::runtime::fake::block_on(async {
            let mp = Multipart::new()
                .with_boundary("SKIP_EMPTY")
                .unwrap()
                .part(Part::stream(
                    "s",
                    StreamingBody::new(EmptyThenDataBody { step: 0 }),
                ));
            let mut body = mp.into_streaming_body();
            let mut collected = BytesMut::new();
            while let Some(frame) = body.frame().await {
                let data = frame.unwrap().into_data().unwrap();
                assert!(!data.is_empty(), "stream must not yield empty data frames");
                collected.put_slice(&data);
            }
            assert_eq!(
                collected.as_ref(),
                b"--SKIP_EMPTY\r\nContent-Disposition: form-data; name=\"s\"\r\n\r\nchunk\r\n--SKIP_EMPTY--\r\n"
            );

            // Preserves original AioductError variant without stringifying into Other.
            struct TimeoutBody;
            impl Body for TimeoutBody {
                type Data = Bytes;
                type Error = AioductError;

                fn poll_frame(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
                {
                    Poll::Ready(Some(Err(AioductError::Timeout)))
                }
            }

            let err = Multipart::new()
                .part(Part::stream("t", StreamingBody::new(TimeoutBody)))
                .into_streaming_body()
                .collect()
                .await
                .unwrap_err();
            assert!(
                matches!(err, AioductError::Timeout),
                "expected Timeout error preserved directly, got {err:?}"
            );
        });
    }

    #[test]
    fn local_multipart_streams_non_send_and_widened_parts() {
        use std::cell::Cell;
        use std::rc::Rc;
        use std::task::Waker;

        struct LocalChunksBody {
            chunks: std::vec::IntoIter<Bytes>,
            emitted: Rc<Cell<usize>>,
        }

        impl Body for LocalChunksBody {
            type Data = Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                match self.chunks.next() {
                    Some(chunk) => {
                        self.emitted.set(self.emitted.get() + 1);
                        Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
                    }
                    None => Poll::Ready(None),
                }
            }
        }

        let emitted = Rc::new(Cell::new(0));
        let local_stream = StreamingBody::local(LocalChunksBody {
            chunks: vec![Bytes::from_static(b"hello "), Bytes::from_static(b"local")].into_iter(),
            emitted: Rc::clone(&emitted),
        });
        let send_stream =
            StreamingBody::new(http_body_util::Full::new(Bytes::from_static(b"from-send")));

        let mp = Multipart::local()
            .with_boundary("LOCAL_BOUNDARY")
            .unwrap()
            .text("meta", "v1")
            .part(Part::bytes("buf", "bytes-part"))
            .part(
                Part::stream("local_file", local_stream)
                    .file_name("local.txt")
                    .mime_str("text/plain"),
            )
            .part(Part::stream("send_file", send_stream));
        assert!(mp.has_streaming_parts());

        let mut body = mp.into_streaming_body();
        assert!(!body.is_end_stream());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = BytesMut::new();
        loop {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    out.put_slice(&frame.into_data().unwrap());
                }
                Poll::Ready(None) => break,
                other => panic!("unexpected poll result: {other:?}"),
            }
        }
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(emitted.get(), 2);
        assert_eq!(
            String::from_utf8(out.to_vec()).unwrap(),
            concat!(
                "--LOCAL_BOUNDARY\r\n",
                "Content-Disposition: form-data; name=\"meta\"\r\n\r\nv1\r\n",
                "--LOCAL_BOUNDARY\r\n",
                "Content-Disposition: form-data; name=\"buf\"\r\n\r\nbytes-part\r\n",
                "--LOCAL_BOUNDARY\r\n",
                "Content-Disposition: form-data; name=\"local_file\"; filename=\"local.txt\"\r\n",
                "Content-Type: text/plain\r\n\r\nhello local\r\n",
                "--LOCAL_BOUNDARY\r\n",
                "Content-Disposition: form-data; name=\"send_file\"\r\n\r\nfrom-send\r\n",
                "--LOCAL_BOUNDARY--\r\n",
            )
        );

        // Multipart<SendMode>::into_local widens buffered + streaming parts cleanly.
        let widened: Multipart<LocalMode> = Multipart::new()
            .with_boundary("WIDEN")
            .unwrap()
            .text("a", "1")
            .part(Part::stream(
                "s",
                StreamingBody::new(http_body_util::Full::new(Bytes::from_static(b"2"))),
            ))
            .into_local();
        let mut body = widened.into_streaming_body();
        let mut out = BytesMut::new();
        while let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) {
            out.put_slice(&frame.into_data().unwrap());
        }
        assert_eq!(
            String::from_utf8(out.to_vec()).unwrap(),
            concat!(
                "--WIDEN\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n",
                "--WIDEN\r\nContent-Disposition: form-data; name=\"s\"\r\n\r\n2\r\n",
                "--WIDEN--\r\n",
            )
        );
    }
}
