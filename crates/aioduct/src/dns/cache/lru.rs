//! Bounded, `#![forbid(unsafe_code)]`, index-based doubly-linked LRU store.
//!
//! All lookup, promotion, insertion, removal, and tail-eviction operations run
//! in O(1) expected time with zero `unsafe`, zero `Rc`/`RefCell`, and a backing
//! slot vector strictly bounded by `max_entries` via an intrusive free-list.

use std::collections::HashMap;
use std::hash::Hash;
use std::mem;

#[derive(Clone, Debug)]
struct OccupiedSlot<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Clone, Debug)]
enum Slot<K, V> {
    Occupied(OccupiedSlot<K, V>),
    Vacant { next_free: Option<usize> },
}

/// Bounded O(1) LRU map backed by `Vec<Slot>` + `HashMap<K, usize>` and an
/// intrusive vacant-slot free-list.
#[derive(Clone, Debug)]
pub(super) struct BoundedLru<K, V> {
    max_entries: usize,
    index: HashMap<K, usize>,
    slots: Vec<Slot<K, V>>,
    /// Most-recently-used slot index.
    head: Option<usize>,
    /// Least-recently-used slot index.
    tail: Option<usize>,
    /// Head of the intrusive singly-linked free-list of vacant slots.
    free_head: Option<usize>,
}

impl<K, V> BoundedLru<K, V>
where
    K: Eq + Hash + Clone,
{
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            index: HashMap::new(),
            slots: Vec::new(),
            head: None,
            tail: None,
            free_head: None,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub(super) fn index_of(&self, key: &K) -> Option<usize> {
        self.index.get(key).copied()
    }

    pub(super) fn get_by_index(&self, idx: usize) -> Option<&V> {
        match self.slots.get(idx) {
            Some(Slot::Occupied(slot)) => Some(&slot.value),
            _ => None,
        }
    }

    /// Promotes the occupied slot at `idx` to the MRU front in O(1).
    pub(super) fn promote(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        if !matches!(self.slots.get(idx), Some(Slot::Occupied(_))) {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    /// Inserts or replaces `key => value`, promoting the entry to MRU and
    /// evicting the LRU tail if inserting a new key at capacity.
    ///
    /// When `max_entries == 0`, this is a no-op and returns `false`.
    pub(super) fn insert(&mut self, key: K, value: V) -> bool {
        if self.max_entries == 0 {
            return false;
        }

        if let Some(&idx) = self.index.get(&key) {
            if let Some(Slot::Occupied(slot)) = self.slots.get_mut(idx) {
                slot.value = value;
                self.promote(idx);
                return true;
            }
            // Recover cleanly if index ever diverged from slots (unreachable
            // under normal operation, avoids any panic).
            self.index.remove(&key);
        }

        while self.index.len() >= self.max_entries {
            if self.pop_lru().is_none() {
                break;
            }
        }

        let occupied = Slot::Occupied(OccupiedSlot {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        });

        let idx = if let Some(free_idx) = self.pop_free_slot() {
            if let Some(slot) = self.slots.get_mut(free_idx) {
                *slot = occupied;
                free_idx
            } else {
                let pushed_idx = self.slots.len();
                self.slots.push(occupied);
                pushed_idx
            }
        } else {
            let pushed_idx = self.slots.len();
            self.slots.push(occupied);
            pushed_idx
        };

        self.index.insert(key, idx);
        self.attach_front(idx);
        true
    }

    /// Removes `key` if present and returns its value in O(1).
    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.index.remove(key)?;
        self.free_occupied_slot(idx).map(|(_, value)| value)
    }

    /// Removes the occupied slot at `idx` (updating both the linked list and
    /// key index) in O(1).
    pub(super) fn remove_by_index(&mut self, idx: usize) -> Option<(K, V)> {
        let (key, value) = self.free_occupied_slot(idx)?;
        self.index.remove(&key);
        Some((key, value))
    }

    /// Evicts and returns the least-recently-used entry in O(1).
    pub(super) fn pop_lru(&mut self) -> Option<(K, V)> {
        let tail_idx = self.tail?;
        self.remove_by_index(tail_idx)
    }

    /// Evicts and returns the least-recently-used entry satisfying `predicate`,
    /// leaving all non-matching entries in their existing relative LRU order.
    pub(super) fn remove_lru_matching(
        &mut self,
        mut predicate: impl FnMut(&K, &V) -> bool,
    ) -> Option<(K, V)> {
        let mut cursor = self.tail;
        while let Some(idx) = cursor {
            let (prev, matched) = match self.slots.get(idx) {
                Some(Slot::Occupied(slot)) => (slot.prev, predicate(&slot.key, &slot.value)),
                _ => break,
            };
            if matched {
                return self.remove_by_index(idx);
            }
            cursor = prev;
        }
        None
    }

    /// Removes all entries for which `predicate(&key, &value)` returns `false`,
    /// preserving the relative LRU order of retained entries. Returns the
    /// number of removed entries.
    pub(super) fn retain(&mut self, mut predicate: impl FnMut(&K, &V) -> bool) -> usize {
        let mut removed = 0usize;
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let (next, keep) = match self.slots.get(idx) {
                Some(Slot::Occupied(slot)) => (slot.next, predicate(&slot.key, &slot.value)),
                _ => break,
            };
            if !keep && self.remove_by_index(idx).is_some() {
                removed += 1;
            }
            cursor = next;
        }
        removed
    }

    /// Visits all occupied entries in MRU-to-LRU order without mutating order.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(super) fn for_each(&self, mut f: impl FnMut(&K, &V)) {
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            match self.slots.get(idx) {
                Some(Slot::Occupied(slot)) => {
                    f(&slot.key, &slot.value);
                    cursor = slot.next;
                }
                _ => break,
            }
        }
    }

    /// Returns `true` if any occupied entry satisfies `predicate` without
    /// mutating LRU order.
    pub(super) fn any(&self, mut predicate: impl FnMut(&K, &V) -> bool) -> bool {
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            match self.slots.get(idx) {
                Some(Slot::Occupied(slot)) => {
                    if predicate(&slot.key, &slot.value) {
                        return true;
                    }
                    cursor = slot.next;
                }
                _ => break,
            }
        }
        false
    }

    /// Clears all entries and resets the linked list and free-list.
    pub(super) fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.head = None;
        self.tail = None;
        self.free_head = None;
    }

    fn pop_free_slot(&mut self) -> Option<usize> {
        let free_idx = self.free_head?;
        match self.slots.get(free_idx) {
            Some(Slot::Vacant { next_free }) => {
                self.free_head = *next_free;
                Some(free_idx)
            }
            _ => {
                self.free_head = None;
                None
            }
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = match self.slots.get_mut(idx) {
            Some(Slot::Occupied(slot)) => (slot.prev.take(), slot.next.take()),
            _ => return,
        };

        match prev {
            Some(prev_idx) => {
                if let Some(Slot::Occupied(prev_slot)) = self.slots.get_mut(prev_idx) {
                    prev_slot.next = next;
                }
            }
            None => {
                self.head = next;
            }
        }

        match next {
            Some(next_idx) => {
                if let Some(Slot::Occupied(next_slot)) = self.slots.get_mut(next_idx) {
                    next_slot.prev = prev;
                }
            }
            None => {
                self.tail = prev;
            }
        }
    }

    fn attach_front(&mut self, idx: usize) {
        let old_head = self.head;
        let Some(Slot::Occupied(slot)) = self.slots.get_mut(idx) else {
            return;
        };
        slot.prev = None;
        slot.next = old_head;

        match old_head {
            Some(head_idx) => {
                if let Some(Slot::Occupied(head_slot)) = self.slots.get_mut(head_idx) {
                    head_slot.prev = Some(idx);
                }
            }
            None => {
                self.tail = Some(idx);
            }
        }
        self.head = Some(idx);
    }

    fn free_occupied_slot(&mut self, idx: usize) -> Option<(K, V)> {
        if !matches!(self.slots.get(idx), Some(Slot::Occupied(_))) {
            return None;
        }
        self.detach(idx);
        let next_free = self.free_head;
        let slot = self.slots.get_mut(idx)?;
        let previous = mem::replace(slot, Slot::Vacant { next_free });
        match previous {
            Slot::Occupied(occupied) => {
                self.free_head = Some(idx);
                Some((occupied.key, occupied.value))
            }
            Slot::Vacant { .. } => {
                *slot = previous;
                None
            }
        }
    }
}

#[cfg(test)]
impl<K, V> BoundedLru<K, V>
where
    K: Eq + Hash + Clone + std::fmt::Debug,
    V: std::fmt::Debug,
{
    /// Returns the allocated backing slot count (occupied + vacant).
    pub(super) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Collects keys in MRU-to-LRU order for deterministic testing.
    pub(super) fn keys_mru_to_lru(&self) -> Vec<K> {
        let mut out = Vec::with_capacity(self.index.len());
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            match self.slots.get(idx) {
                Some(Slot::Occupied(slot)) => {
                    out.push(slot.key.clone());
                    cursor = slot.next;
                }
                other => panic!("corrupt LRU chain at slot {idx}: {other:?}"),
            }
        }
        out
    }

    /// Exhaustively validates all doubly-linked list, index, capacity, and
    /// free-list invariants.
    pub(super) fn assert_invariants(&self) {
        assert!(
            self.index.len() <= self.max_entries,
            "len {} exceeded max_entries {}",
            self.index.len(),
            self.max_entries
        );
        assert!(
            self.slots.len() <= self.max_entries,
            "slot_count {} exceeded max_entries {} (free-list leak)",
            self.slots.len(),
            self.max_entries
        );

        let mut seen_occupied = vec![false; self.slots.len()];
        let mut forward = Vec::new();
        let mut cursor = self.head;
        let mut expected_prev = None;
        while let Some(idx) = cursor {
            assert!(idx < self.slots.len(), "head/next index out of bounds");
            assert!(!seen_occupied[idx], "cycle detected in LRU forward walk");
            seen_occupied[idx] = true;
            match &self.slots[idx] {
                Slot::Occupied(slot) => {
                    assert_eq!(slot.prev, expected_prev, "broken prev pointer at {idx}");
                    assert_eq!(
                        self.index.get(&slot.key),
                        Some(&idx),
                        "index mismatch for key {:?}",
                        slot.key
                    );
                    forward.push(idx);
                    expected_prev = Some(idx);
                    cursor = slot.next;
                }
                Slot::Vacant { .. } => panic!("vacant slot {idx} reachable from head"),
            }
        }
        assert_eq!(self.tail, expected_prev, "tail pointer mismatch");
        assert_eq!(
            forward.len(),
            self.index.len(),
            "forward walk length did not match index.len()"
        );

        let mut reverse = Vec::new();
        let mut rev_cursor = self.tail;
        let mut expected_next = None;
        while let Some(idx) = rev_cursor {
            match &self.slots[idx] {
                Slot::Occupied(slot) => {
                    assert_eq!(slot.next, expected_next, "broken next pointer at {idx}");
                    reverse.push(idx);
                    expected_next = Some(idx);
                    rev_cursor = slot.prev;
                }
                Slot::Vacant { .. } => panic!("vacant slot {idx} reachable from tail"),
            }
        }
        assert_eq!(self.head, expected_next, "head pointer mismatch");
        reverse.reverse();
        assert_eq!(forward, reverse, "forward and reverse walks diverged");

        let mut seen_vacant = vec![false; self.slots.len()];
        let mut free_count = 0usize;
        let mut free_cursor = self.free_head;
        while let Some(idx) = free_cursor {
            assert!(idx < self.slots.len(), "free-list index out of bounds");
            assert!(!seen_occupied[idx], "slot {idx} is both occupied and free");
            assert!(!seen_vacant[idx], "cycle detected in free-list at {idx}");
            seen_vacant[idx] = true;
            free_count += 1;
            match self.slots[idx] {
                Slot::Vacant { next_free } => free_cursor = next_free,
                Slot::Occupied(_) => panic!("occupied slot {idx} reachable from free_head"),
            }
        }

        assert_eq!(
            forward.len() + free_count,
            self.slots.len(),
            "orphaned slot detected: {} occupied + {} vacant != {} total",
            forward.len(),
            free_count,
            self.slots.len()
        );
    }
}
