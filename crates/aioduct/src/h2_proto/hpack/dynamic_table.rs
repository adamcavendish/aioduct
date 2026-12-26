//! RFC 7541 §4 FIFO dynamic header table with strict octet-size accounting
//! and optional O(1) hash indexing for the HPACK encoder.

use std::collections::VecDeque;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};

/// Pre-validated regular HTTP/2 header field cached on decoder dynamic-table
/// entries so steady-state indexed lookups skip redundant byte validation,
/// `HeaderName::from_bytes`, and `HeaderValue::from_maybe_shared` scans.
#[derive(Clone, Debug)]
pub(crate) struct CachedHeader {
    pub(crate) name: HeaderName,
    pub(crate) value: HeaderValue,
}

/// Per-entry overhead mandated by RFC 7541 §4.1 (32 octets).
pub(super) const ENTRY_OVERHEAD: usize = 32;

/// Default HPACK dynamic table size limit (RFC 9113 §6.5.2: 4,096 octets).
pub(super) const DEFAULT_MAX_TABLE_SIZE: usize = 4_096;

/// Sentinel sequence number indicating an empty hash slot or chain end.
const NO_SEQ: u64 = u64::MAX;

/// Initial power-of-two slot capacity for open-addressed encoder hash tables.
const INITIAL_HASH_SLOTS: usize = 64;

/// FxHash 64-bit mixing constant.
const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Clone, Debug)]
enum DynamicEntry {
    /// Raw `(name, value)` pair used by the HPACK encoder and by decoder
    /// entries that are pseudo-headers, malformed, or skipped past header-list
    /// limits.
    Raw { name: Bytes, value: Bytes },
    /// Pre-validated regular HTTP/2 header stored directly as
    /// `(HeaderName, HeaderValue)` in the decoder's dynamic table so both
    /// literal insertion and indexed lookups avoid duplicate `Bytes` clones.
    Cached(CachedHeader),
}

impl DynamicEntry {
    #[inline]
    fn name_bytes(&self) -> &[u8] {
        match self {
            Self::Raw { name, .. } => name.as_ref(),
            Self::Cached(cached) => cached.name.as_str().as_bytes(),
        }
    }

    #[inline]
    fn value_bytes(&self) -> &[u8] {
        match self {
            Self::Raw { value, .. } => value.as_ref(),
            Self::Cached(cached) => cached.value.as_bytes(),
        }
    }

    //= references/rfc/rfc7541.txt#section-4.1
    //# The size of an entry is the sum of its name's length in octets (as
    //# defined in Section 5.2), its value's length in octets, and 32.
    #[inline]
    fn size(&self) -> usize {
        entry_size(self.name_bytes().len(), self.value_bytes().len())
    }
}

/// Borrowed view of a single decoder dynamic-table entry.
pub(super) enum DynamicEntryRef<'a> {
    Raw { name: &'a Bytes, value: &'a Bytes },
    Cached(&'a CachedHeader),
}

#[inline]
pub(super) fn entry_size(name_len: usize, value_len: usize) -> usize {
    name_len
        .saturating_add(value_len)
        .saturating_add(ENTRY_OVERHEAD)
}

#[inline]
fn fx_mix(state: u64, word: u64) -> u64 {
    (state.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

#[inline]
fn fx_hash_bytes(mut bytes: &[u8]) -> u64 {
    let mut hash = bytes.len() as u64;
    while let Some((chunk, rest)) = bytes.split_first_chunk::<8>() {
        hash = fx_mix(hash, u64::from_le_bytes(*chunk));
        bytes = rest;
    }
    if let Some((chunk, rest)) = bytes.split_first_chunk::<4>() {
        hash = fx_mix(hash, u64::from(u32::from_le_bytes(*chunk)));
        bytes = rest;
    }
    for &b in bytes {
        hash = fx_mix(hash, u64::from(b));
    }
    hash
}

#[inline]
fn fx_hash_pair(name_hash: u64, value: &[u8]) -> u64 {
    fx_mix(name_hash ^ 0x9e37_79b9_7f4a_7c15, fx_hash_bytes(value))
}

#[derive(Clone, Copy, Debug)]
struct HashSlot {
    hash: u64,
    head_seq: u64,
}

impl HashSlot {
    const EMPTY: Self = Self {
        hash: 0,
        head_seq: NO_SEQ,
    };
}

/// Compact open-addressed table mapping a 64-bit hash to the newest sequence
/// number inserted with that hash.
#[derive(Debug)]
struct HashTable {
    slots: Vec<HashSlot>,
    occupied: usize,
}

impl HashTable {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            occupied: 0,
        }
    }

    fn clear(&mut self) {
        if self.occupied > 0 {
            self.slots.fill(HashSlot::EMPTY);
            self.occupied = 0;
        }
    }

    #[inline]
    fn needs_rebuild(&self, live_entries: usize) -> bool {
        if self.slots.is_empty() {
            return true;
        }
        // Rebuild when occupied slots (including stale evicted heads) exceed
        // 66% load factor, or when live entries outgrow half the table.
        self.occupied.saturating_mul(3) >= self.slots.len().saturating_mul(2)
            || live_entries.saturating_mul(2) >= self.slots.len()
    }

    fn reset_for_live_count(&mut self, live_entries: usize) {
        let min_slots = live_entries
            .saturating_mul(2)
            .saturating_add(16)
            .next_power_of_two()
            .max(INITIAL_HASH_SLOTS);
        if self.slots.len() < min_slots {
            self.slots.resize(min_slots, HashSlot::EMPTY);
        }
        self.slots.fill(HashSlot::EMPTY);
        self.occupied = 0;
    }

    #[inline]
    fn lookup_head(&self, hash: u64, oldest_live_seq: u64) -> u64 {
        let len = self.slots.len();
        if len == 0 {
            return NO_SEQ;
        }
        let mask = len - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot.head_seq == NO_SEQ {
                return NO_SEQ;
            }
            if slot.hash == hash {
                return if slot.head_seq >= oldest_live_seq {
                    slot.head_seq
                } else {
                    NO_SEQ
                };
            }
            pos = (pos + 1) & mask;
        }
    }

    /// Insert `seq` as the newest head for `hash`, returning the prior live
    /// head sequence number (or `NO_SEQ` if none was live).
    #[inline]
    fn insert_head(&mut self, hash: u64, seq: u64, oldest_live_seq: u64) -> u64 {
        debug_assert!(!self.slots.is_empty());
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        let mut first_stale: Option<usize> = None;
        loop {
            let slot = self.slots[pos];
            if slot.head_seq == NO_SEQ {
                let target = first_stale.unwrap_or(pos);
                if first_stale.is_none() {
                    self.occupied += 1;
                }
                self.slots[target] = HashSlot {
                    hash,
                    head_seq: seq,
                };
                return NO_SEQ;
            }
            if slot.hash == hash {
                let prev = if slot.head_seq >= oldest_live_seq {
                    slot.head_seq
                } else {
                    NO_SEQ
                };
                self.slots[pos].head_seq = seq;
                return prev;
            }
            if first_stale.is_none() && slot.head_seq < oldest_live_seq {
                first_stale = Some(pos);
            }
            pos = (pos + 1) & mask;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EntryLinks {
    prev_pair: u64,
    prev_name: u64,
}

/// Optional O(1) encoder lookup index kept in lockstep with `DynamicTable.entries`.
///
/// The HPACK decoder never calls `find` or `find_name`, so decoder tables omit
/// this index and pay zero hashing or metadata overhead.
#[derive(Debug)]
struct EncoderIndex {
    next_seq: u64,
    links: VecDeque<EntryLinks>,
    pairs: HashTable,
    names: HashTable,
}

impl EncoderIndex {
    fn new() -> Self {
        Self {
            next_seq: 0,
            links: VecDeque::new(),
            pairs: HashTable::new(),
            names: HashTable::new(),
        }
    }

    fn clear(&mut self) {
        self.links.clear();
        self.pairs.clear();
        self.names.clear();
    }

    fn pop_back(&mut self) {
        let _ = self.links.pop_back();
    }

    fn rebuild(&mut self, entries: &VecDeque<DynamicEntry>) {
        let live = entries.len();
        let oldest_live_seq = self.next_seq - (live as u64);
        self.pairs.reset_for_live_count(live);
        self.names.reset_for_live_count(live);
        debug_assert_eq!(self.links.len(), live);

        // Rebuild oldest-to-newest so newest entries end up at the head of each chain.
        for offset in (0..live).rev() {
            let entry = &entries[offset];
            let seq = self.next_seq - 1 - (offset as u64);
            let name_hash = fx_hash_bytes(entry.name_bytes());
            let pair_hash = fx_hash_pair(name_hash, entry.value_bytes());
            let prev_pair = self.pairs.insert_head(pair_hash, seq, oldest_live_seq);
            let prev_name = self.names.insert_head(name_hash, seq, oldest_live_seq);
            self.links[offset] = EntryLinks {
                prev_pair,
                prev_name,
            };
        }
    }

    fn on_insert(&mut self, entries: &VecDeque<DynamicEntry>) {
        let live = entries.len();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let oldest_live_seq = self.next_seq - (live as u64);

        if self.pairs.needs_rebuild(live) || self.names.needs_rebuild(live) {
            self.links.push_front(EntryLinks {
                prev_pair: NO_SEQ,
                prev_name: NO_SEQ,
            });
            self.rebuild(entries);
            return;
        }

        let entry = &entries[0];
        let name_hash = fx_hash_bytes(entry.name_bytes());
        let pair_hash = fx_hash_pair(name_hash, entry.value_bytes());
        let prev_pair = self.pairs.insert_head(pair_hash, seq, oldest_live_seq);
        let prev_name = self.names.insert_head(name_hash, seq, oldest_live_seq);
        self.links.push_front(EntryLinks {
            prev_pair,
            prev_name,
        });
    }

    #[inline]
    fn find_pair_with_hash(
        &self,
        entries: &VecDeque<DynamicEntry>,
        oldest_live_seq: u64,
        name_hash: u64,
        name: &[u8],
        value: &[u8],
    ) -> Option<usize> {
        let pair_hash = fx_hash_pair(name_hash, value);
        let mut seq = self.pairs.lookup_head(pair_hash, oldest_live_seq);
        while seq != NO_SEQ && seq >= oldest_live_seq {
            let idx = (self.next_seq - 1 - seq) as usize;
            let entry = &entries[idx];
            if entry.name_bytes() == name && entry.value_bytes() == value {
                return Some(idx);
            }
            seq = self.links[idx].prev_pair;
        }
        None
    }

    fn find_exact(
        &self,
        entries: &VecDeque<DynamicEntry>,
        name: &[u8],
        value: &[u8],
    ) -> Option<usize> {
        let live = entries.len();
        if live == 0 {
            return None;
        }
        let oldest_live_seq = self.next_seq - (live as u64);
        let name_hash = fx_hash_bytes(name);
        self.find_pair_with_hash(entries, oldest_live_seq, name_hash, name, value)
    }

    fn find(
        &self,
        entries: &VecDeque<DynamicEntry>,
        name: &[u8],
        value: &[u8],
    ) -> Option<(usize, bool)> {
        let live = entries.len();
        if live == 0 {
            return None;
        }
        let oldest_live_seq = self.next_seq - (live as u64);
        let name_hash = fx_hash_bytes(name);
        if let Some(idx) =
            self.find_pair_with_hash(entries, oldest_live_seq, name_hash, name, value)
        {
            return Some((idx, true));
        }

        let mut seq = self.names.lookup_head(name_hash, oldest_live_seq);
        while seq != NO_SEQ && seq >= oldest_live_seq {
            let idx = (self.next_seq - 1 - seq) as usize;
            if entries[idx].name_bytes() == name {
                return Some((idx, false));
            }
            seq = self.links[idx].prev_name;
        }

        None
    }

    fn find_name(&self, entries: &VecDeque<DynamicEntry>, name: &[u8]) -> Option<usize> {
        let live = entries.len();
        if live == 0 {
            return None;
        }
        let oldest_live_seq = self.next_seq - (live as u64);
        let name_hash = fx_hash_bytes(name);
        let mut seq = self.names.lookup_head(name_hash, oldest_live_seq);
        while seq != NO_SEQ && seq >= oldest_live_seq {
            let idx = (self.next_seq - 1 - seq) as usize;
            if entries[idx].name_bytes() == name {
                return Some(idx);
            }
            seq = self.links[idx].prev_name;
        }
        None
    }
}

/// FIFO dynamic table ordered newest-first (`entries[0]` is dynamic index 0,
/// i.e., HPACK index 62).
#[derive(Debug)]
pub(super) struct DynamicTable {
    entries: VecDeque<DynamicEntry>,
    size: usize,
    max_size: usize,
    index: Option<Box<EncoderIndex>>,
}

impl DynamicTable {
    /// Create an unindexed dynamic table (for HPACK decoding).
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
            index: None,
        }
    }

    /// Create a hash-indexed dynamic table (for O(1) HPACK encoding lookups).
    pub(super) fn new_indexed(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
            index: Some(Box::new(EncoderIndex::new())),
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn size(&self) -> usize {
        self.size
    }

    pub(super) fn max_size(&self) -> usize {
        self.max_size
    }

    /// Look up a 0-based raw dynamic entry (`0` = HPACK index 62, most recent).
    /// Returns `None` for decoder-cached entries; use [`Self::get_ref`] when
    /// inspecting decoder tables that store [`CachedHeader`] entries.
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(super) fn get(&self, dynamic_index: usize) -> Option<(&Bytes, &Bytes)> {
        self.entries
            .get(dynamic_index)
            .and_then(|entry| match entry {
                DynamicEntry::Raw { name, value } => Some((name, value)),
                DynamicEntry::Cached(_) => None,
            })
    }

    /// Look up a 0-based dynamic entry's field name slice.
    #[inline]
    pub(super) fn get_name_bytes(&self, dynamic_index: usize) -> Option<&[u8]> {
        self.entries
            .get(dynamic_index)
            .map(DynamicEntry::name_bytes)
    }

    /// Look up a 0-based dynamic entry along with any cached validated header.
    #[inline]
    pub(super) fn get_ref(&self, dynamic_index: usize) -> Option<DynamicEntryRef<'_>> {
        self.entries.get(dynamic_index).map(|entry| match entry {
            DynamicEntry::Raw { name, value } => DynamicEntryRef::Raw { name, value },
            DynamicEntry::Cached(cached) => DynamicEntryRef::Cached(cached),
        })
    }

    /// Search the dynamic table for an exact `(name, value)` match only,
    /// skipping the name-only probe when the static table already supplied a
    /// name index.
    pub(super) fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(index) = &self.index {
            return index.find_exact(&self.entries, name, value);
        }
        self.entries
            .iter()
            .position(|entry| entry.name_bytes() == name && entry.value_bytes() == value)
    }

    /// Search the dynamic table for an exact `(name, value)` match or first name match.
    /// Returns `(0-based dynamic index, exact_value_match)`.
    pub(super) fn find(&self, name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(index) = &self.index {
            return index.find(&self.entries, name, value);
        }
        let mut name_match = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.name_bytes() == name {
                if entry.value_bytes() == value {
                    return Some((idx, true));
                }
                if name_match.is_none() {
                    name_match = Some(idx);
                }
            }
        }
        name_match.map(|idx| (idx, false))
    }

    /// Search the dynamic table for the newest entry matching `name`, ignoring value.
    pub(super) fn find_name(&self, name: &[u8]) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(index) = &self.index {
            return index.find_name(&self.entries, name);
        }
        self.entries
            .iter()
            .position(|entry| entry.name_bytes() == name)
    }

    //= references/rfc/rfc7541.txt#section-4.3
    //# Whenever the maximum size for the dynamic table is reduced, entries
    //# are evicted from the end of the dynamic table until the size of the
    //# dynamic table is less than or equal to the maximum size.
    pub(super) fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict_to_fit(0);
    }

    //= references/rfc/rfc7541.txt#section-4.4
    //# Before a new entry is added to the dynamic table, entries are evicted
    //# from the end of the dynamic table until the size of the dynamic table
    //# is less than or equal to (maximum size - new entry size) or until the
    //# table is empty.
    //#
    //# If the size of the new entry is less than or equal to the maximum
    //# size, that entry is added to the table.  It is not an error to
    //# attempt to add an entry that is larger than the maximum size; an
    //# attempt to add an entry larger than the maximum size causes the table
    //# to be emptied of all existing entries and results in an empty table.
    //= references/rfc/rfc7541.txt#section-2.3.2
    //# The dynamic table consists of a list of header fields maintained in
    //# first-in, first-out order.  The first and newest entry in a dynamic
    //# table is at the lowest index, and the oldest entry of a dynamic table
    //# is at the highest index.
    //
    //= references/rfc/rfc7541.txt#section-2.3.2
    //# The dynamic table can contain duplicate entries (i.e., entries with
    //# the same name and same value).  Therefore, duplicate entries MUST NOT
    //# be treated as an error by a decoder.
    pub(super) fn insert(&mut self, name: Bytes, value: Bytes) {
        self.insert_entry(DynamicEntry::Raw { name, value });
    }

    pub(super) fn insert_cached(&mut self, cached: CachedHeader) {
        self.insert_entry(DynamicEntry::Cached(cached));
    }

    fn insert_entry(&mut self, entry: DynamicEntry) {
        let added = entry.size();
        if added > self.max_size {
            self.entries.clear();
            self.size = 0;
            if let Some(index) = &mut self.index {
                index.clear();
            }
            return;
        }
        self.evict_to_fit(added);
        self.entries.push_front(entry);
        self.size += added;
        if let Some(index) = &mut self.index {
            index.on_insert(&self.entries);
        }
    }

    fn evict_to_fit(&mut self, needed: usize) {
        while self.size.saturating_add(needed) > self.max_size {
            let Some(evicted) = self.entries.pop_back() else {
                self.size = 0;
                break;
            };
            self.size -= evicted.size();
            if let Some(index) = &mut self.index {
                index.pop_back();
            }
        }
        if self.entries.is_empty()
            && let Some(index) = &mut self.index
        {
            index.clear();
        }
    }
}
