//! RFC 7541 §4 FIFO dynamic header table with strict octet-size accounting.

use std::collections::VecDeque;

use bytes::Bytes;

/// Per-entry overhead mandated by RFC 7541 §4.1 (32 octets).
pub(super) const ENTRY_OVERHEAD: usize = 32;

/// Default HPACK dynamic table size limit (RFC 9113 §6.5.2: 4,096 octets).
pub(super) const DEFAULT_MAX_TABLE_SIZE: usize = 4_096;

#[derive(Clone, Debug)]
struct DynamicEntry {
    name: Bytes,
    value: Bytes,
}

impl DynamicEntry {
    //= references/rfc/rfc7541.txt#section-4.1
    //# The size of an entry is the sum of its name's length in octets (as
    //# defined in Section 5.2), its value's length in octets, and 32.
    #[inline]
    fn size(&self) -> usize {
        entry_size(self.name.len(), self.value.len())
    }
}

#[inline]
pub(super) fn entry_size(name_len: usize, value_len: usize) -> usize {
    name_len
        .saturating_add(value_len)
        .saturating_add(ENTRY_OVERHEAD)
}

/// FIFO dynamic table ordered newest-first (`entries[0]` is dynamic index 0,
/// i.e., HPACK index 62).
#[derive(Debug)]
pub(super) struct DynamicTable {
    entries: VecDeque<DynamicEntry>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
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

    /// Look up a 0-based dynamic entry (`0` = HPACK index 62, most recent).
    #[inline]
    pub(super) fn get(&self, dynamic_index: usize) -> Option<(&Bytes, &Bytes)> {
        self.entries
            .get(dynamic_index)
            .map(|entry| (&entry.name, &entry.value))
    }

    /// Search the dynamic table for an exact `(name, value)` match or first name match.
    /// Returns `(0-based dynamic index, exact_value_match)`.
    pub(super) fn find(&self, name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        let mut name_match = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.name.as_ref() == name {
                if entry.value.as_ref() == value {
                    return Some((idx, true));
                }
                if name_match.is_none() {
                    name_match = Some(idx);
                }
            }
        }
        name_match.map(|idx| (idx, false))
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
    pub(super) fn insert(&mut self, name: Bytes, value: Bytes) {
        let added = entry_size(name.len(), value.len());
        if added > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict_to_fit(added);
        self.entries.push_front(DynamicEntry { name, value });
        self.size += added;
    }

    fn evict_to_fit(&mut self, needed: usize) {
        while self.size.saturating_add(needed) > self.max_size {
            let Some(evicted) = self.entries.pop_back() else {
                self.size = 0;
                break;
            };
            self.size -= evicted.size();
        }
    }
}
