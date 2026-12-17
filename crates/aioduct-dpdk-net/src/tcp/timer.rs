use std::array;
use std::collections::HashMap;
use std::hash::Hash;
use std::mem;

/// Logical TCP per-connection timer slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum TimerKind {
    Retransmit = 0,
    RackReorder = 1,
    Tlp = 2,
    DelayedAck = 3,
    Persist = 4,
    Keepalive = 5,
    FinWait2 = 6,
    Pacing = 7,
}

impl TimerKind {
    pub(crate) const COUNT: usize = 8;
}

/// Zero-allocation per-connection timer bank (`O(1)` arm, cancel, and earliest deadline).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ConnTimers {
    deadlines: [Option<u64>; TimerKind::COUNT],
}

impl ConnTimers {
    pub(crate) fn arm(&mut self, kind: TimerKind, deadline_ns: u64) {
        self.deadlines[kind as usize] = Some(deadline_ns);
    }

    pub(crate) fn cancel(&mut self, kind: TimerKind) {
        self.deadlines[kind as usize] = None;
    }

    pub(crate) fn cancel_all(&mut self) {
        self.deadlines = [None; TimerKind::COUNT];
    }

    pub(crate) fn is_armed(&self, kind: TimerKind) -> bool {
        self.deadlines[kind as usize].is_some()
    }

    /// Return `true` and clear the timer if `kind` is armed and `deadline_ns <= now_ns`.
    pub(crate) fn take_expired(&mut self, kind: TimerKind, now_ns: u64) -> bool {
        if let Some(dl) = self.deadlines[kind as usize]
            && dl <= now_ns
        {
            self.deadlines[kind as usize] = None;
            return true;
        }
        false
    }

    /// Return the earliest armed deadline across all 8 timer slots.
    pub(crate) fn earliest(&self) -> Option<u64> {
        self.deadlines.into_iter().flatten().min()
    }
}

/// Base tick granularity of [`TimerWheel`] (100 microseconds) to support sub-ms datacenter RACK timers.
const WHEEL_TICK_NS: u64 = 100_000;
/// Slots per wheel level (`64 == u64::BITS`, enabling single-instruction occupancy bitmaps).
const SLOTS_PER_LEVEL: usize = 64;
const SLOT_SHIFT: u32 = 6;
const SLOT_MASK: u64 = (SLOTS_PER_LEVEL as u64) - 1;
/// 4 hierarchical levels covering `6.4 ms`, `409.6 ms`, `26.2 s`, and `~28 min`.
const WHEEL_LEVELS: usize = 4;

#[derive(Clone, Copy, Debug)]
struct WheelEntry<K: Copy> {
    deadline_ns: u64,
    key: K,
}

#[derive(Clone, Copy, Debug)]
enum SlotLoc {
    Level { level: u8, slot: u8, idx: usize },
    Overflow { idx: usize },
}

#[derive(Debug)]
struct WheelSlot<K: Copy> {
    entries: Vec<WheelEntry<K>>,
    min_deadline_ns: u64,
}

impl<K: Copy> Default for WheelSlot<K> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            min_deadline_ns: u64::MAX,
        }
    }
}

impl<K: Copy> WheelSlot<K> {
    fn push(&mut self, entry: WheelEntry<K>) -> usize {
        self.min_deadline_ns = self.min_deadline_ns.min(entry.deadline_ns);
        let idx = self.entries.len();
        self.entries.push(entry);
        idx
    }

    fn recompute_min(&mut self) {
        self.min_deadline_ns = self
            .entries
            .iter()
            .map(|e| e.deadline_ns)
            .min()
            .unwrap_or(u64::MAX);
    }

    fn take_all(&mut self) -> Vec<WheelEntry<K>> {
        self.min_deadline_ns = u64::MAX;
        mem::take(&mut self.entries)
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Per-worker 4-level hierarchical timing wheel with `O(1)` insert, exact `O(1)` swap-remove
/// cancellation (zero stale entries), and `O(1)` exact earliest-deadline query via 64-bit bitmaps.
#[derive(Debug)]
pub(crate) struct TimerWheel<K: Copy + Eq + Hash> {
    cursor_tick: u64,
    bitmaps: [u64; WHEEL_LEVELS],
    levels: [[WheelSlot<K>; SLOTS_PER_LEVEL]; WHEEL_LEVELS],
    overflow: Vec<WheelEntry<K>>,
    overflow_min_ns: u64,
    locations: HashMap<K, SlotLoc>,
}

impl<K: Copy + Eq + Hash> Default for TimerWheel<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Copy + Eq + Hash> TimerWheel<K> {
    pub(crate) fn new() -> Self {
        Self {
            cursor_tick: 0,
            bitmaps: [0u64; WHEEL_LEVELS],
            levels: array::from_fn(|_| array::from_fn(|_| WheelSlot::default())),
            overflow: Vec::new(),
            overflow_min_ns: u64::MAX,
            locations: HashMap::new(),
        }
    }

    /// Schedule (or reschedule) `key` to wake at `deadline_ns` in `O(1)` without leaving stale entries.
    pub(crate) fn schedule(&mut self, key: K, deadline_ns: u64) {
        self.cancel(key);
        self.insert_entry(WheelEntry { deadline_ns, key });
    }

    /// Cancel any pending timer for `key` in `O(1)` via swap-remove.
    pub(crate) fn cancel(&mut self, key: K) {
        let Some(loc) = self.locations.remove(&key) else {
            return;
        };
        match loc {
            SlotLoc::Level { level, slot, idx } => {
                let l = usize::from(level);
                let s = usize::from(slot);
                let bucket = &mut self.levels[l][s];
                let removed = bucket.entries.swap_remove(idx);
                if idx < bucket.entries.len() {
                    let moved_key = bucket.entries[idx].key;
                    self.locations
                        .insert(moved_key, SlotLoc::Level { level, slot, idx });
                }
                if bucket.is_empty() {
                    bucket.min_deadline_ns = u64::MAX;
                    self.bitmaps[l] &= !(1u64 << s);
                } else if removed.deadline_ns == bucket.min_deadline_ns {
                    bucket.recompute_min();
                }
            }
            SlotLoc::Overflow { idx } => {
                let removed = self.overflow.swap_remove(idx);
                if idx < self.overflow.len() {
                    let moved_key = self.overflow[idx].key;
                    self.locations.insert(moved_key, SlotLoc::Overflow { idx });
                }
                if self.overflow.is_empty() {
                    self.overflow_min_ns = u64::MAX;
                } else if removed.deadline_ns == self.overflow_min_ns {
                    self.overflow_min_ns = self
                        .overflow
                        .iter()
                        .map(|e| e.deadline_ns)
                        .min()
                        .unwrap_or(u64::MAX);
                }
            }
        }
    }

    /// Drain all keys with `deadline_ns <= now_ns` into `out`.
    pub(crate) fn poll_expired(&mut self, now_ns: u64, out: &mut Vec<K>) {
        let target_tick = now_ns / WHEEL_TICK_NS;
        if self.locations.is_empty() {
            self.cursor_tick = self.cursor_tick.max(target_tick);
            return;
        }
        if target_tick < self.cursor_tick {
            return;
        }

        let start_tick = self.cursor_tick;
        let delta = target_tick - start_tick;
        if delta < SLOTS_PER_LEVEL as u64 {
            // Normal incremental advance: visit due L0 slots and cascade higher levels on boundaries.
            for step in 0..=delta {
                let tick = start_tick + step;
                self.cursor_tick = tick;
                let l0_idx = (tick & SLOT_MASK) as usize;
                if (self.bitmaps[0] & (1u64 << l0_idx)) != 0 {
                    self.drain_l0_slot(l0_idx, now_ns, out);
                }
                if step > 0 {
                    for level in 1..WHEEL_LEVELS {
                        let shift = (level as u32) * SLOT_SHIFT;
                        if (tick & ((1u64 << shift) - 1)) == 0 {
                            let idx = ((tick >> shift) & SLOT_MASK) as usize;
                            if (self.bitmaps[level] & (1u64 << idx)) != 0 {
                                self.cascade_or_fire_slot(level, idx, now_ns, out);
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
        } else {
            // Large time jump (e.g., idle sleep or test jump): fire or re-bucket any occupied
            // slot that is due OR now falls within a lower level's horizon so no timer can
            // ever be stranded behind a skipped boundary.
            self.cursor_tick = target_tick;
            for level in 0..WHEEL_LEVELS {
                let lower_horizon_ns = if level == 0 {
                    now_ns
                } else {
                    let lower_span_ticks = 1u64 << ((level as u32) * SLOT_SHIFT);
                    target_tick
                        .saturating_add(lower_span_ticks)
                        .saturating_mul(WHEEL_TICK_NS)
                };
                let mut mask = self.bitmaps[level];
                while mask != 0 {
                    let idx = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if self.levels[level][idx].min_deadline_ns <= lower_horizon_ns {
                        self.cascade_or_fire_slot(level, idx, now_ns, out);
                    }
                }
            }
        }

        // Re-bucket or fire overflow entries whenever the earliest overflow entry enters L3 range.
        let l3_horizon_ns = self
            .cursor_tick
            .saturating_add(1u64 << ((WHEEL_LEVELS as u32) * SLOT_SHIFT))
            .saturating_mul(WHEEL_TICK_NS);
        if !self.overflow.is_empty() && self.overflow_min_ns <= l3_horizon_ns {
            let entries = mem::take(&mut self.overflow);
            self.overflow_min_ns = u64::MAX;
            for entry in entries {
                self.locations.remove(&entry.key);
                if entry.deadline_ns <= now_ns {
                    out.push(entry.key);
                } else {
                    self.insert_entry(entry);
                }
            }
        }
    }

    /// Return the exact earliest scheduled deadline across all levels and overflow in `O(1)`.
    pub(crate) fn next_deadline_ns(&self) -> Option<u64> {
        if self.locations.is_empty() {
            return None;
        }
        let mut earliest = self.overflow_min_ns;
        for level in 0..WHEEL_LEVELS {
            let mask = self.bitmaps[level];
            if mask == 0 {
                continue;
            }
            let shift = (level as u32) * SLOT_SHIFT;
            let cur_slot = ((self.cursor_tick >> shift) & SLOT_MASK) as u32;
            let rotated = mask.rotate_right(cur_slot);
            let rel = rotated.trailing_zeros();
            let idx = ((cur_slot + rel) & (SLOT_MASK as u32)) as usize;
            earliest = earliest.min(self.levels[level][idx].min_deadline_ns);
            // For higher levels (`level >= 1`), `cur_slot` can hold wrapped far-future entries
            // (`delta` near the full level span) while the next occupied slot holds an imminent
            // timer. Checking both `rel == 0` and the next occupied bit keeps this strictly O(1)
            // and mathematically exact.
            if level > 0 && rel == 0 {
                let rest = rotated & !1u64;
                if rest != 0 {
                    let rel2 = rest.trailing_zeros();
                    let idx2 = ((cur_slot + rel2) & (SLOT_MASK as u32)) as usize;
                    earliest = earliest.min(self.levels[level][idx2].min_deadline_ns);
                }
            }
        }
        (earliest < u64::MAX).then_some(earliest)
    }

    pub(crate) fn clear(&mut self) {
        for level in 0..WHEEL_LEVELS {
            let mut mask = self.bitmaps[level];
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                self.levels[level][idx].entries.clear();
                self.levels[level][idx].min_deadline_ns = u64::MAX;
            }
            self.bitmaps[level] = 0;
        }
        self.overflow.clear();
        self.overflow_min_ns = u64::MAX;
        self.locations.clear();
    }

    fn insert_entry(&mut self, entry: WheelEntry<K>) {
        let target_tick = (entry.deadline_ns / WHEEL_TICK_NS).max(self.cursor_tick);
        let delta = target_tick.saturating_sub(self.cursor_tick);
        for level in 0..WHEEL_LEVELS {
            let span = 1u64 << (((level as u32) + 1) * SLOT_SHIFT);
            if delta < span {
                let shift = (level as u32) * SLOT_SHIFT;
                let slot = ((target_tick >> shift) & SLOT_MASK) as usize;
                let idx = self.levels[level][slot].push(entry);
                self.bitmaps[level] |= 1u64 << slot;
                self.locations.insert(
                    entry.key,
                    SlotLoc::Level {
                        level: level as u8,
                        slot: slot as u8,
                        idx,
                    },
                );
                return;
            }
        }
        let idx = self.overflow.len();
        self.overflow_min_ns = self.overflow_min_ns.min(entry.deadline_ns);
        self.overflow.push(entry);
        self.locations.insert(entry.key, SlotLoc::Overflow { idx });
    }

    fn drain_l0_slot(&mut self, slot: usize, now_ns: u64, out: &mut Vec<K>) {
        let entries = self.levels[0][slot].take_all();
        self.bitmaps[0] &= !(1u64 << slot);
        for entry in entries {
            self.locations.remove(&entry.key);
            if entry.deadline_ns <= now_ns {
                out.push(entry.key);
            } else {
                // Sub-tick remainder within the same 100 us bucket: keep in L0 slot.
                let idx = self.levels[0][slot].push(entry);
                self.bitmaps[0] |= 1u64 << slot;
                self.locations.insert(
                    entry.key,
                    SlotLoc::Level {
                        level: 0,
                        slot: slot as u8,
                        idx,
                    },
                );
            }
        }
    }

    fn cascade_or_fire_slot(&mut self, level: usize, slot: usize, now_ns: u64, out: &mut Vec<K>) {
        let entries = self.levels[level][slot].take_all();
        self.bitmaps[level] &= !(1u64 << slot);
        for entry in entries {
            self.locations.remove(&entry.key);
            if entry.deadline_ns <= now_ns {
                out.push(entry.key);
            } else {
                self.insert_entry(entry);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_timers_arm_expire_and_cancel() {
        let mut t = ConnTimers::default();
        assert_eq!(t.earliest(), None);
        t.arm(TimerKind::Retransmit, 500);
        t.arm(TimerKind::DelayedAck, 100);
        assert_eq!(t.earliest(), Some(100));
        assert!(!t.take_expired(TimerKind::DelayedAck, 99));
        assert!(t.take_expired(TimerKind::DelayedAck, 100));
        assert_eq!(t.earliest(), Some(500));
        t.cancel(TimerKind::Retransmit);
        assert_eq!(t.earliest(), None);
    }

    #[test]
    fn timer_wheel_handles_large_jump_rotation_and_exact_reschedule() {
        let mut wheel: TimerWheel<u32> = TimerWheel::new();
        assert_eq!(wheel.next_deadline_ns(), None);

        // Level 0 (0.5 ms), Level 1 (40 ms), Level 2 (2 s), Level 3 (60 s), Overflow (1 hour).
        wheel.schedule(1, 500_000);
        wheel.schedule(2, 40_000_000);
        wheel.schedule(3, 2_000_000_000);
        wheel.schedule(4, 60_000_000_000);
        wheel.schedule(5, 3_600_000_000_000);
        assert_eq!(wheel.next_deadline_ns(), Some(500_000));

        // Rescheduling key 5 repeatedly MUST NOT accumulate stale overflow entries.
        for i in 1..=50u64 {
            wheel.schedule(5, (3_600_000_000_000) + i * 1_000_000);
        }
        assert_eq!(wheel.overflow.len(), 1);

        let mut out = Vec::new();
        wheel.poll_expired(500_000, &mut out);
        assert_eq!(out, vec![1]);
        assert_eq!(wheel.next_deadline_ns(), Some(40_000_000));

        // Large jump (`delta >= 64`) landing inside L1's bucket BEFORE an unexpired timer
        // MUST cascade it into L0 rather than stranding it for 409.6 ms!
        let mut w_jump: TimerWheel<u32> = TimerWheel::new();
        w_jump.schedule(10, 150 * WHEEL_TICK_NS); // L1 slot 2 (128..191)
        out.clear();
        w_jump.poll_expired(130 * WHEEL_TICK_NS, &mut out); // jumps past boundary 128 into slot 2
        assert!(out.is_empty());
        assert_eq!(w_jump.next_deadline_ns(), Some(150 * WHEEL_TICK_NS));
        // Incremental ticks must fire key 10 on time at tick 150!
        w_jump.poll_expired(150 * WHEEL_TICK_NS, &mut out);
        assert_eq!(out, vec![10]);

        // Higher-level rotation test: cur_slot holds a wrapped far-future timer while cur_slot+1
        // holds an imminent timer -> `next_deadline_ns()` MUST return the imminent timer!
        let mut w_rot: TimerWheel<u32> = TimerWheel::new();
        w_rot.poll_expired(10 * WHEEL_TICK_NS, &mut out);
        w_rot.schedule(20, (4096 + 5) * WHEEL_TICK_NS); // wraps into L1 slot 0 (cur_slot)
        w_rot.schedule(21, 90 * WHEEL_TICK_NS); // L1 slot 1 (cur_slot + 1)
        assert_eq!(w_rot.next_deadline_ns(), Some(90 * WHEEL_TICK_NS));
    }
}
