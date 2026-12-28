//! Sans-IO HPACK header compression encoder and decoder (RFC 7541).

mod dynamic_table;
pub(crate) mod huffman;
mod static_table;
#[cfg(test)]
mod tests;

use bytes::Bytes;

pub(crate) use self::dynamic_table::CachedHeader;
use self::dynamic_table::{DEFAULT_MAX_TABLE_SIZE, DynamicEntryRef, DynamicTable, entry_size};
use self::static_table::{STATIC_TABLE_LEN, StaticMatch};

/// Capacity threshold above which the decoder's reusable Huffman scratch
/// buffer is shrunk back down after decoding an unusually large string.
const HUFFMAN_SCRATCH_SHRINK_THRESHOLD: usize = 16 * 1024;

/// Maximum number of continuation bytes allowed after the prefix octet in an
/// RFC 7541 §5.1 integer encoding (caps decoded integers within `u32`).
const MAX_INT_CONTINUATION_BYTES: usize = 5;

/// Upper bound on consecutive dynamic table size updates at the start of a
/// single header block to prevent peer CPU spin attacks.
const MAX_TABLE_SIZE_UPDATES_PER_BLOCK: usize = 32;

/// Maximum active dynamic table size our HPACK encoder will allocate even if
/// the peer advertises a much larger `SETTINGS_HEADER_TABLE_SIZE` (up to 4 GiB).
///
/// RFC 7541 §4.2 allows an encoder to choose any active size less than or equal
/// to the peer's advertised maximum.
const MAX_ENCODER_TABLE_SIZE: usize = 64 * 1024;

/// Control-flow rejection returned by HPACK decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HpackRejection {
    /// Input ended mid-integer or mid-string.
    UnexpectedEof,
    /// RFC 7541 §5.1 integer overflowed `u32` or exceeded continuation limit.
    IntegerOverflow,
    /// Indexed representation referenced `0` or an index beyond the active table.
    InvalidIndex,
    /// Huffman string contained EOS or invalid / over-long padding.
    InvalidHuffman,
    /// Dynamic table size update appeared after a header field representation.
    TableSizeUpdateAfterHeader,
    /// Dynamic table size update exceeded the protocol-acknowledged limit.
    TableSizeUpdateExceedsLimit,
    /// Too many consecutive dynamic table size updates in one header block.
    TooManyTableSizeUpdates,
    /// Decoded header block exceeded the configured `SETTINGS_MAX_HEADER_LIST_SIZE`.
    ///
    /// The decoder still finishes processing the wire block so the dynamic table
    /// stays synchronized with the peer for subsequent streams.
    HeaderListTooLarge,
}

/// Indexing policy for one outgoing HPACK header field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Indexing {
    /// Insert into the dynamic table (RFC 7541 §6.2.1).
    Incremental,
    /// Do not index in this hop, but intermediaries may index (RFC 7541 §6.2.2).
    Without,
    /// Never index in any hop — used for sensitive values (RFC 7541 §6.2.3).
    NeverIndexed,
}

/// A single decoded header field emitted by [`Decoder::decode`].
#[cfg(any(test, feature = "__fuzz"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DecodedField {
    pub(crate) name: Bytes,
    pub(crate) value: Bytes,
    pub(crate) sensitive: bool,
}

/// Borrowed/cached view of a decoded HPACK field passed to
/// [`Decoder::decode_with_cache`] so response header/trailer decoding avoids
/// redundant `Bytes` clones and re-validation on steady-state dynamic hits.
pub(crate) enum DecodedHeaderField<'a> {
    /// Indexed hit in the decoder's dynamic table carrying a previously
    /// validated RFC 9113 regular `(HeaderName, HeaderValue)` pair.
    Cached(&'a CachedHeader),
    /// Indexed hit in the static table (zero-allocation `'static` slices).
    Static {
        name: &'static [u8],
        value: &'static [u8],
    },
    /// Indexed hit in the dynamic table stored in raw `Bytes` form (e.g.
    /// pseudo-header or previously rejected field).
    DynamicRaw { name: &'a [u8], value: &'a Bytes },
    /// Literal field whose name and value are borrowed from the input slice or
    /// the decoder's reusable scratch buffers (zero upfront `Bytes` allocation).
    Literal {
        name: &'a [u8],
        value: &'a [u8],
        sensitive: bool,
        /// `true` when this field is about to be inserted into the dynamic
        /// table and the caller may return `Some(CachedHeader)` to cache the
        /// validated `(HeaderName, HeaderValue)` pair.
        will_index: bool,
    },
}

/// RFC 7541 HPACK header block encoder.
#[derive(Debug)]
pub(crate) struct Encoder {
    table: DynamicTable,
    /// Hard upper bound negotiated via the peer's `SETTINGS_HEADER_TABLE_SIZE`.
    protocol_max_size: usize,
    /// Minimum table size reached since the last encoded header block, if a
    /// size update needs to be emitted before the next block (RFC 7541 §4.2).
    pending_min_size: Option<usize>,
    /// Target active table size to emit if different from `pending_min_size` or
    /// if a single update is pending.
    pending_target_size: Option<usize>,
    use_huffman: bool,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TABLE_SIZE)
    }
}

impl Encoder {
    pub(crate) fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new_indexed(max_table_size),
            protocol_max_size: max_table_size,
            pending_min_size: None,
            pending_target_size: None,
            use_huffman: true,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_huffman(mut self, enabled: bool) -> Self {
        self.use_huffman = enabled;
        self
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn table_max_size(&self) -> usize {
        self.table.max_size()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn table_size(&self) -> usize {
        self.table.size()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn table_len(&self) -> usize {
        self.table.len()
    }

    /// Update the maximum dynamic table size allowed by the remote peer's
    /// `SETTINGS_HEADER_TABLE_SIZE`.
    ///
    /// RFC 7541 §4.2 allows an encoder to choose any active size `<=` the
    /// peer's advertised limit; we cap the active table at
    /// [`MAX_ENCODER_TABLE_SIZE`] so a hostile peer advertising `u32::MAX`
    /// cannot force a 4 GiB dynamic table allocation, while still emitting the
    /// minimum size reached between two header blocks before the final size.
    pub(crate) fn update_max_table_size(&mut self, new_max: usize) {
        self.protocol_max_size = new_max;
        let effective = new_max.min(MAX_ENCODER_TABLE_SIZE);
        if effective == self.table.max_size() && self.pending_target_size.is_none() {
            return;
        }
        self.table.set_max_size(effective);
        let min_seen = self
            .pending_min_size
            .map_or(effective, |prev| prev.min(effective));
        self.pending_min_size = Some(min_seen);
        self.pending_target_size = Some(effective);
    }

    /// Emit any pending RFC 7541 §6.3 dynamic table size updates at the start
    /// of a header block.
    //= references/rfc/rfc7541.txt#section-4.2
    //# Multiple updates to the maximum table size can occur between the
    //# transmission of two header blocks.  In the case that this size is
    //# changed more than once in this interval, the smallest maximum table
    //# size that occurs in that interval MUST be signaled in a dynamic table
    //# size update.  The final maximum size is always signaled, resulting in
    //# at most two dynamic table size updates.
    pub(crate) fn begin_block(&mut self, out: &mut Vec<u8>) {
        if let Some(target) = self.pending_target_size.take() {
            if let Some(min_seen) = self.pending_min_size.take()
                && min_seen < target
            {
                encode_integer(min_seen as u32, 5, 0x20, out);
            }
            encode_integer(target as u32, 5, 0x20, out);
        }
    }

    /// Encode one header field into `out`. Call [`Self::begin_block`] once at
    /// the start of each header block before encoding fields.
    pub(crate) fn encode_field(
        &mut self,
        name: &[u8],
        value: &[u8],
        indexing: Indexing,
        out: &mut Vec<u8>,
    ) {
        //= references/rfc/rfc7541.txt#section-6.2.3
        //# A literal header field never indexed representation starts with the
        //# '0001' 4-bit pattern.
        //#
        //# When a header field is represented as a literal header field never
        //# indexed, it MUST always be encoded with this specific literal
        //# representation.  In particular, when a peer sends a header field that
        //# it received represented as a literal header field never indexed, it
        //# MUST use the same representation to forward this header field.
        if indexing == Indexing::NeverIndexed {
            let name_index = self.find_name_index(name);
            self.encode_literal(name_index, name, value, 4, 0x10, out);
            return;
        }

        // Check static table first (shorter indices, zero dynamic table cost).
        let (name_index, static_name_idx) = match static_table::find(name, value) {
            Some(StaticMatch::Exact(index)) => {
                encode_integer(index as u32, 7, 0x80, out);
                return;
            }
            Some(StaticMatch::NameOnly(idx)) => {
                // Static table already gave a shorter name index; only probe
                // the dynamic table for an exact `(name, value)` match.
                if let Some(dyn_idx) = self.table.find_exact(name, value) {
                    let index = STATIC_TABLE_LEN + 1 + dyn_idx;
                    encode_integer(index as u32, 7, 0x80, out);
                    return;
                }
                (Some(idx), Some(idx))
            }
            None => match self.table.find(name, value) {
                Some((dyn_idx, true)) => {
                    let index = STATIC_TABLE_LEN + 1 + dyn_idx;
                    encode_integer(index as u32, 7, 0x80, out);
                    return;
                }
                Some((dyn_idx, false)) => (Some(STATIC_TABLE_LEN + 1 + dyn_idx), None),
                None => (None, None),
            },
        };

        // Avoid evicting the entire table for an entry that cannot fit anyway.
        let can_index = indexing == Indexing::Incremental
            && entry_size(name.len(), value.len()) <= self.table.max_size();

        if can_index {
            self.encode_literal(name_index, name, value, 6, 0x40, out);
            let stored_name = static_name_idx.and_then(static_table::get).map_or_else(
                || Bytes::copy_from_slice(name),
                |(n, _)| Bytes::from_static(n),
            );
            self.table
                .insert(stored_name, Bytes::copy_from_slice(value));
        } else {
            self.encode_literal(name_index, name, value, 4, 0x00, out);
        }
    }

    fn find_name_index(&self, name: &[u8]) -> Option<usize> {
        if let Some(idx) = static_table::find_name(name) {
            return Some(idx);
        }
        self.table
            .find_name(name)
            .map(|dyn_idx| STATIC_TABLE_LEN + 1 + dyn_idx)
    }

    fn encode_literal(
        &self,
        name_index: Option<usize>,
        name: &[u8],
        value: &[u8],
        prefix_bits: u8,
        prefix_pattern: u8,
        out: &mut Vec<u8>,
    ) {
        match name_index {
            Some(index) => encode_integer(index as u32, prefix_bits, prefix_pattern, out),
            None => {
                out.push(prefix_pattern);
                self.encode_string(name, out);
            }
        }
        self.encode_string(value, out);
    }

    fn encode_string(&self, data: &[u8], out: &mut Vec<u8>) {
        if self.use_huffman {
            let huff_len = huffman::encoded_len(data);
            if huff_len < data.len() {
                out.reserve(huff_len.saturating_add(5));
                encode_integer(huff_len as u32, 7, 0x80, out);
                huffman::encode(data, out);
                return;
            }
        }
        out.reserve(data.len().saturating_add(5));
        encode_integer(data.len() as u32, 7, 0x00, out);
        out.extend_from_slice(data);
    }
}

/// RFC 7541 HPACK header block decoder.
#[derive(Debug)]
pub(crate) struct Decoder {
    table: DynamicTable,
    /// Upper bound on dynamic table size updates advertised via local
    /// `SETTINGS_HEADER_TABLE_SIZE`.
    max_allowed_table_size: usize,
    /// Reusable scratch buffer for Huffman-decoded literal values.
    huffman_scratch: Vec<u8>,
    /// Reusable scratch buffer for Huffman-decoded or dynamic-table-referenced
    /// literal names.
    name_scratch: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TABLE_SIZE)
    }
}

impl Decoder {
    pub(crate) fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_table_size),
            max_allowed_table_size: max_table_size,
            huffman_scratch: Vec::new(),
            name_scratch: Vec::new(),
        }
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn table_max_size(&self) -> usize {
        self.table.max_size()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn table_size(&self) -> usize {
        self.table.size()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn max_allowed_table_size(&self) -> usize {
        self.max_allowed_table_size
    }

    /// Update the maximum dynamic table size that the peer is permitted to
    /// signal via RFC 7541 §6.3 dynamic table size updates.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn set_max_allowed_table_size(&mut self, max_size: usize) {
        self.max_allowed_table_size = max_size;
        if self.table.max_size() > max_size {
            self.table.set_max_size(max_size);
        }
    }

    /// Decode a complete HPACK header block fragment, discarding emitted fields
    /// while keeping the connection-wide dynamic table synchronized.
    pub(crate) fn decode_discard(
        &mut self,
        input: &[u8],
        max_header_list_size: usize,
    ) -> Result<(), HpackRejection> {
        self.decode_with_cache(input, max_header_list_size, |_| None)
    }

    /// Decode a complete HPACK header block fragment, invoking `on_field` for
    /// each decoded field while enforcing `max_header_list_size`.
    ///
    /// If the decoded header list exceeds `max_header_list_size`, this method
    /// still finishes decoding the remaining block to keep the dynamic table
    /// synchronized with the peer and then returns
    /// `Err(HpackRejection::HeaderListTooLarge)` (unless a wire-level HPACK
    /// compression error occurs, which takes precedence).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn decode(
        &mut self,
        input: &[u8],
        max_header_list_size: usize,
        mut on_field: impl FnMut(DecodedField),
    ) -> Result<(), HpackRejection> {
        self.decode_with_cache(input, max_header_list_size, |field| {
            match field {
                DecodedHeaderField::Cached(cached) => {
                    on_field(DecodedField {
                        name: Bytes::copy_from_slice(cached.name.as_str().as_bytes()),
                        value: Bytes::copy_from_slice(cached.value.as_bytes()),
                        sensitive: false,
                    });
                }
                DecodedHeaderField::Static { name, value } => {
                    on_field(DecodedField {
                        name: Bytes::from_static(name),
                        value: Bytes::from_static(value),
                        sensitive: false,
                    });
                }
                DecodedHeaderField::DynamicRaw { name, value } => {
                    on_field(DecodedField {
                        name: Bytes::copy_from_slice(name),
                        value: value.clone(),
                        sensitive: false,
                    });
                }
                DecodedHeaderField::Literal {
                    name,
                    value,
                    sensitive,
                    ..
                } => {
                    on_field(DecodedField {
                        name: Bytes::copy_from_slice(name),
                        value: Bytes::copy_from_slice(value),
                        sensitive,
                    });
                }
            }
            None
        })
    }

    /// Decode a complete HPACK header block fragment with optional decoder-side
    /// validated header caching for dynamic-table entries.
    pub(crate) fn decode_with_cache(
        &mut self,
        mut input: &[u8],
        max_header_list_size: usize,
        mut on_field: impl FnMut(DecodedHeaderField<'_>) -> Option<CachedHeader>,
    ) -> Result<(), HpackRejection> {
        let mut saw_header = false;
        let mut table_updates: usize = 0;
        let mut list_size: usize = 0;
        let mut list_size_exceeded = false;

        while !input.is_empty() {
            let first = input[0];
            if (first & 0x80) != 0 {
                // 6.1. Indexed Header Field Representation (1xxxxxxx)
                saw_header = true;
                let index = decode_integer(&mut input, 7)? as usize;
                //= references/rfc/rfc7541.txt#section-6.1
                //# The index value of 0 is not used.  It MUST be treated as a decoding
                //# error if found in an indexed header field representation.
                if index == 0 {
                    return Err(HpackRejection::InvalidIndex);
                }
                if let Some((name, value)) = static_table::get(index) {
                    list_size = list_size.saturating_add(entry_size(name.len(), value.len()));
                    if list_size > max_header_list_size {
                        list_size_exceeded = true;
                    } else if !list_size_exceeded {
                        let _ = on_field(DecodedHeaderField::Static { name, value });
                    }
                } else {
                    //= references/rfc/rfc7541.txt#section-2.3.3
                    //# Indices strictly greater than the sum of the lengths of both tables
                    //# MUST be treated as a decoding error.
                    let dyn_idx = index - STATIC_TABLE_LEN - 1;
                    let entry = self
                        .table
                        .get_ref(dyn_idx)
                        .ok_or(HpackRejection::InvalidIndex)?;
                    match entry {
                        DynamicEntryRef::Cached(cached) => {
                            list_size = list_size.saturating_add(entry_size(
                                cached.name.as_str().len(),
                                cached.value.len(),
                            ));
                            if list_size > max_header_list_size {
                                list_size_exceeded = true;
                            } else if !list_size_exceeded {
                                let _ = on_field(DecodedHeaderField::Cached(cached));
                            }
                        }
                        DynamicEntryRef::Raw { name, value } => {
                            list_size =
                                list_size.saturating_add(entry_size(name.len(), value.len()));
                            if list_size > max_header_list_size {
                                list_size_exceeded = true;
                            } else if !list_size_exceeded {
                                let _ = on_field(DecodedHeaderField::DynamicRaw {
                                    name: name.as_ref(),
                                    value,
                                });
                            }
                        }
                    }
                }
            } else if (first & 0x40) != 0 {
                // 6.2.1. Literal Header Field with Incremental Indexing (01xxxxxx)
                //= references/rfc/rfc7541.txt#section-6.2.1
                //# A literal header field with incremental indexing representation
                //# results in appending a header field to the decoded header list and
                //# inserting it as a new entry into the dynamic table.
                saw_header = true;
                let name_index = decode_integer(&mut input, 6)? as usize;
                let static_name_hit: Option<&'static [u8]>;
                let name_bytes: &[u8] = if name_index == 0 {
                    static_name_hit = None;
                    decode_string_slice(&mut input, &mut self.name_scratch)?
                } else if let Some((static_name, _)) = static_table::get(name_index) {
                    static_name_hit = Some(static_name);
                    static_name
                } else {
                    static_name_hit = None;
                    let dyn_idx = name_index - STATIC_TABLE_LEN - 1;
                    let found = self
                        .table
                        .get_name_bytes(dyn_idx)
                        .ok_or(HpackRejection::InvalidIndex)?;
                    self.name_scratch.clear();
                    self.name_scratch.extend_from_slice(found);
                    self.name_scratch.as_slice()
                };
                let value_bytes = decode_string_slice(&mut input, &mut self.huffman_scratch)?;
                list_size =
                    list_size.saturating_add(entry_size(name_bytes.len(), value_bytes.len()));
                if list_size > max_header_list_size {
                    list_size_exceeded = true;
                }
                let cached = if !list_size_exceeded {
                    on_field(DecodedHeaderField::Literal {
                        name: name_bytes,
                        value: value_bytes,
                        sensitive: false,
                        will_index: true,
                    })
                } else {
                    None
                };
                if let Some(cached) = cached {
                    self.table.insert_cached(cached);
                } else {
                    let raw_name = match static_name_hit {
                        Some(static_name) => Bytes::from_static(static_name),
                        None => Bytes::copy_from_slice(name_bytes),
                    };
                    self.table
                        .insert(raw_name, Bytes::copy_from_slice(value_bytes));
                }
            } else if (first & 0x20) != 0 {
                // 6.3. Dynamic Table Size Update (001xxxxx)
                //= references/rfc/rfc7541.txt#section-4.2
                //# A change in the maximum size of the dynamic table is signaled via a
                //# dynamic table size update (see Section 6.3).  This dynamic table size
                //# update MUST occur at the beginning of the first header block
                //# following the change to the dynamic table size.
                if saw_header {
                    return Err(HpackRejection::TableSizeUpdateAfterHeader);
                }
                table_updates += 1;
                if table_updates > MAX_TABLE_SIZE_UPDATES_PER_BLOCK {
                    return Err(HpackRejection::TooManyTableSizeUpdates);
                }
                let new_size = decode_integer(&mut input, 5)? as usize;
                //= references/rfc/rfc7541.txt#section-6.3
                //# The new maximum size MUST be lower than or equal to the limit
                //# determined by the protocol using HPACK.  A value that exceeds this
                //# limit MUST be treated as a decoding error.
                if new_size > self.max_allowed_table_size {
                    return Err(HpackRejection::TableSizeUpdateExceedsLimit);
                }
                self.table.set_max_size(new_size);
            } else {
                // 6.2.2 Without Indexing (0000xxxx) or 6.2.3 Never Indexed (0001xxxx)
                //= references/rfc/rfc7541.txt#section-6.2.2
                //# A literal header field without indexing representation results in
                //# appending a header field to the decoded header list without altering
                //# the dynamic table.
                saw_header = true;
                let sensitive = (first & 0x10) != 0;
                let name_index = decode_integer(&mut input, 4)? as usize;
                let name_bytes: &[u8] = if name_index == 0 {
                    decode_string_slice(&mut input, &mut self.name_scratch)?
                } else if let Some((static_name, _)) = static_table::get(name_index) {
                    static_name
                } else {
                    let dyn_idx = name_index - STATIC_TABLE_LEN - 1;
                    self.table
                        .get_name_bytes(dyn_idx)
                        .ok_or(HpackRejection::InvalidIndex)?
                };
                let value_bytes = decode_string_slice(&mut input, &mut self.huffman_scratch)?;
                list_size =
                    list_size.saturating_add(entry_size(name_bytes.len(), value_bytes.len()));
                if list_size > max_header_list_size {
                    list_size_exceeded = true;
                } else if !list_size_exceeded {
                    let _ = on_field(DecodedHeaderField::Literal {
                        name: name_bytes,
                        value: value_bytes,
                        sensitive,
                        will_index: false,
                    });
                }
            }
        }

        if self.huffman_scratch.capacity() > HUFFMAN_SCRATCH_SHRINK_THRESHOLD {
            self.huffman_scratch = Vec::new();
        }
        if self.name_scratch.capacity() > HUFFMAN_SCRATCH_SHRINK_THRESHOLD {
            self.name_scratch = Vec::new();
        }

        if list_size_exceeded {
            return Err(HpackRejection::HeaderListTooLarge);
        }
        Ok(())
    }
}

/// Encode an unsigned integer with an `N`-bit prefix (`1..=8`) per RFC 7541 §5.1.
//= references/rfc/rfc7541.txt#section-5.1
//# If the integer value is small enough, i.e., strictly less than 2^N-1,
//# it is encoded within the N-bit prefix.
fn encode_integer(value: u32, prefix_bits: u8, prefix_pattern: u8, out: &mut Vec<u8>) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = ((1u32 << prefix_bits) - 1) as u8;
    if value < u32::from(max_prefix) {
        out.push(prefix_pattern | (value as u8));
        return;
    }
    out.push(prefix_pattern | max_prefix);
    let mut remaining = value - u32::from(max_prefix);
    while remaining >= 128 {
        out.push(((remaining & 0x7f) as u8) | 0x80);
        remaining >>= 7;
    }
    out.push(remaining as u8);
}

/// Decode an unsigned integer with an `N`-bit prefix (`1..=8`) per RFC 7541 §5.1.
//= references/rfc/rfc7541.txt#section-5.1
//# Integer encodings that exceed implementation limits -- in
//# value or octet length -- MUST be treated as decoding errors.
fn decode_integer(input: &mut &[u8], prefix_bits: u8) -> Result<u32, HpackRejection> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let (&first, rest) = input.split_first().ok_or(HpackRejection::UnexpectedEof)?;
    *input = rest;

    let max_prefix = ((1u32 << prefix_bits) - 1) as u8;
    let initial = first & max_prefix;
    if initial < max_prefix {
        return Ok(u32::from(initial));
    }

    let mut value = u32::from(max_prefix);
    let mut shift: u32 = 0;
    for _ in 0..MAX_INT_CONTINUATION_BYTES {
        let (&byte, rest) = input.split_first().ok_or(HpackRejection::UnexpectedEof)?;
        *input = rest;
        let low = u32::from(byte & 0x7f);
        let shifted = low.wrapping_shl(shift);
        if (shifted >> shift) != low {
            return Err(HpackRejection::IntegerOverflow);
        }
        value = value
            .checked_add(shifted)
            .ok_or(HpackRejection::IntegerOverflow)?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }

    Err(HpackRejection::IntegerOverflow)
}

#[cfg(feature = "__fuzz")]
pub(super) mod fuzz_access {
    use bytes::Bytes;

    use super::dynamic_table::{DynamicTable, ENTRY_OVERHEAD, entry_size};
    use super::huffman;
    use super::static_table::{
        STATIC_TABLE_LEN, StaticMatch, find as static_find, get as static_get,
    };
    use super::{HpackRejection, decode_integer, decode_string, encode_integer};

    pub(crate) const FUZZ_STATIC_TABLE_LEN: usize = STATIC_TABLE_LEN;
    pub(crate) const FUZZ_ENTRY_OVERHEAD: usize = ENTRY_OVERHEAD;

    pub(crate) fn fuzz_entry_size(name_len: usize, value_len: usize) -> usize {
        entry_size(name_len, value_len)
    }

    pub(crate) fn fuzz_encode_integer(
        value: u32,
        prefix_bits: u8,
        prefix_pattern: u8,
        out: &mut Vec<u8>,
    ) {
        encode_integer(value, prefix_bits, prefix_pattern, out);
    }

    pub(crate) fn fuzz_decode_integer(
        input: &mut &[u8],
        prefix_bits: u8,
    ) -> Result<u32, HpackRejection> {
        decode_integer(input, prefix_bits)
    }

    pub(crate) fn fuzz_decode_string(input: &mut &[u8]) -> Result<Bytes, HpackRejection> {
        decode_string(input)
    }

    pub(crate) fn fuzz_huffman_encoded_len(input: &[u8]) -> usize {
        huffman::encoded_len(input)
    }

    pub(crate) fn fuzz_huffman_encode(input: &[u8], out: &mut Vec<u8>) {
        huffman::encode(input, out);
    }

    pub(crate) fn fuzz_huffman_decode(input: &[u8]) -> Result<Vec<u8>, HpackRejection> {
        huffman::decode(input)
    }

    pub(crate) fn fuzz_static_get(index: usize) -> Option<(&'static [u8], &'static [u8])> {
        static_get(index)
    }

    pub(crate) fn fuzz_static_find_exact(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        static_find(name, value).map(|m| match m {
            StaticMatch::Exact(i) => (i, true),
            StaticMatch::NameOnly(i) => (i, false),
        })
    }

    pub(crate) struct FuzzDynamicTable(DynamicTable);

    impl FuzzDynamicTable {
        pub(crate) fn new(max_size: usize) -> Self {
            Self(DynamicTable::new_indexed(max_size))
        }

        pub(crate) fn len(&self) -> usize {
            self.0.len()
        }

        pub(crate) fn size(&self) -> usize {
            self.0.size()
        }

        pub(crate) fn max_size(&self) -> usize {
            self.0.max_size()
        }

        pub(crate) fn get(&self, idx: usize) -> Option<(&Bytes, &Bytes)> {
            self.0.get(idx)
        }

        pub(crate) fn find(&self, name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
            self.0.find(name, value)
        }

        pub(crate) fn find_name(&self, name: &[u8]) -> Option<usize> {
            self.0.find_name(name)
        }

        pub(crate) fn set_max_size(&mut self, max_size: usize) {
            self.0.set_max_size(max_size);
        }

        pub(crate) fn insert(&mut self, name: Bytes, value: Bytes) {
            self.0.insert(name, value);
        }
    }
}

/// Decode an RFC 7541 §5.2 string literal into a borrowed slice (zero
/// allocation for raw strings; reuses `scratch` for Huffman-encoded strings).
fn decode_string_slice<'a, 'b: 'a>(
    input: &mut &'b [u8],
    scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], HpackRejection> {
    let &first = input.first().ok_or(HpackRejection::UnexpectedEof)?;
    let is_huffman = (first & 0x80) != 0;
    let len = decode_integer(input, 7)? as usize;
    if input.len() < len {
        return Err(HpackRejection::UnexpectedEof);
    }
    let (raw, rest) = input.split_at(len);
    *input = rest;
    if is_huffman {
        huffman::decode_into(raw, scratch)?;
        Ok(scratch.as_slice())
    } else {
        Ok(raw)
    }
}

/// Decode an RFC 7541 §5.2 string literal (raw or Huffman-encoded).
#[cfg(feature = "__fuzz")]
fn decode_string(input: &mut &[u8]) -> Result<Bytes, HpackRejection> {
    let mut scratch = Vec::new();
    let slice = decode_string_slice(input, &mut scratch)?;
    Ok(Bytes::copy_from_slice(slice))
}
