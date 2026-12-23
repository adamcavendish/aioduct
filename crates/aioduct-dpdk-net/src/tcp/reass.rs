use std::iter;

use crate::tcp::seq::SeqNum;

/// Contiguous out-of-order TCP payload segment cached for reassembly.
#[derive(Clone, Debug)]
struct ReassBlock {
    start: SeqNum,
    data: Vec<u8>,
}

impl ReassBlock {
    fn end(&self) -> SeqNum {
        self.start.wrapping_add(self.data.len() as u32)
    }
}

/// Bounded out-of-order TCP reassembly queue with RFC 2018 SACK and RFC 2883 D-SACK tracking.
//= references/rfc/rfc9293.txt#section-3.10.7.4
//# Segments with higher
//# beginning sequence numbers SHOULD be held for later
//# processing (SHLD-31).
#[derive(Debug)]
pub(crate) struct ReassemblyQueue {
    blocks: Vec<ReassBlock>,
    /// Most-recently-updated SACK edges `(left, right)` in MRU order (RFC 2018 §4).
    recent_sack: Vec<(SeqNum, SeqNum)>,
    /// Pending RFC 2883 D-SACK duplicate range to emit as the first SACK block on the next ACK.
    pending_dsack: Option<(SeqNum, SeqNum)>,
    total_bytes: usize,
    max_bytes: usize,
}

impl ReassemblyQueue {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            blocks: Vec::new(),
            recent_sack: Vec::new(),
            pending_dsack: None,
            total_bytes: 0,
            max_bytes: max_bytes.max(16 * 1024),
        }
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Record an RFC 2883 D-SACK range when a segment (or prefix) duplicates bytes `< rcv_nxt`.
    pub(crate) fn record_dsack(&mut self, left: SeqNum, right: SeqNum) {
        if right.gt(left) {
            self.pending_dsack = Some((left, right));
        }
    }

    /// Clear any pending D-SACK after emitting it once on an ACK (RFC 2883 §3).
    pub(crate) fn take_dsack(&mut self) -> Option<(SeqNum, SeqNum)> {
        self.pending_dsack.take()
    }

    /// Insert an out-of-order payload at `seq >= rcv_nxt`, merging overlaps and enforcing
    /// both per-connection (`self.max_bytes`) and per-worker (`worker_avail`) OOO budgets.
    ///
    /// Returns `true` if any bytes overlapped already-buffered OOO data (duplicate).
    pub(crate) fn insert(
        &mut self,
        rcv_nxt: SeqNum,
        mut seq: SeqNum,
        mut payload: &[u8],
        mut worker_avail: usize,
    ) -> bool {
        if payload.is_empty() {
            return false;
        }
        // Trim any bytes below rcv_nxt (caller handles those separately as duplicate/D-SACK).
        if seq.lt(rcv_nxt) {
            let skip = seq.distance_to(rcv_nxt) as usize;
            if skip >= payload.len() {
                return true;
            }
            payload = &payload[skip..];
            seq = rcv_nxt;
        }

        let seg_start = seq;
        let seg_end = seq.wrapping_add(payload.len() as u32);
        let mut had_overlap = false;

        // Check if this segment overlaps or lies inside an existing OOO block for D-SACK.
        for blk in &self.blocks {
            let b_start = blk.start;
            let b_end = blk.end();
            let ov_start = seg_start.max_seq(b_start);
            let ov_end = seg_end.min_seq(b_end);
            if ov_end.gt(ov_start) {
                had_overlap = true;
                self.pending_dsack = Some((ov_start, ov_end));
                break;
            }
        }

        // Find the insertion window of overlapping/adjacent blocks.
        let mut merge_start_idx = self.blocks.len();
        let mut merge_end_idx = self.blocks.len();
        for (idx, blk) in self.blocks.iter().enumerate() {
            if blk.end().ge(seg_start) && merge_start_idx == self.blocks.len() {
                merge_start_idx = idx;
            }
            if blk.start.gt(seg_end) {
                merge_end_idx = idx;
                break;
            }
        }

        if merge_start_idx == merge_end_idx {
            // Disjoint new block: enforce per-connection and per-worker OOO memory budgets.
            let conn_avail = self.max_bytes.saturating_sub(self.total_bytes);
            if conn_avail == 0 || worker_avail == 0 {
                // Only evict the furthest-right block if the new segment is closer to rcv_nxt.
                if let Some(last) = self.blocks.last()
                    && seg_start.lt(last.start)
                {
                    if let Some(ev) = self.blocks.pop() {
                        self.total_bytes = self.total_bytes.saturating_sub(ev.data.len());
                        worker_avail = worker_avail.saturating_add(ev.data.len());
                    }
                } else {
                    return had_overlap;
                }
            }
            let avail = self
                .max_bytes
                .saturating_sub(self.total_bytes)
                .min(worker_avail);
            let take = payload.len().min(avail);
            if take == 0 {
                return had_overlap;
            }
            let insert_pos = self
                .blocks
                .iter()
                .position(|b| b.start.gt(seg_start))
                .unwrap_or(self.blocks.len());
            let new_end = seg_start.wrapping_add(take as u32);
            self.blocks.insert(
                insert_pos,
                ReassBlock {
                    start: seg_start,
                    data: payload[..take].to_vec(),
                },
            );
            self.total_bytes += take;
            self.record_recent(seg_start, new_end);
            return had_overlap;
        }

        // Merge incoming segment with `blocks[merge_start_idx..merge_end_idx]`.
        let merged_start = self.blocks[merge_start_idx].start.min_seq(seg_start);
        let merged_end = self.blocks[merge_end_idx - 1].end().max_seq(seg_end);
        let merged_len = merged_start.distance_to(merged_end) as usize;
        let old_bytes: usize = self.blocks[merge_start_idx..merge_end_idx]
            .iter()
            .map(|b| b.data.len())
            .sum();
        let added = merged_len.saturating_sub(old_bytes);
        if self.total_bytes + added > self.max_bytes || added > worker_avail {
            return had_overlap;
        }

        // Fast path: in-place right-append to a single existing block (avoids O(N^2) reallocation
        // and full-block copies when sequential OOO segments queue behind one lost head packet).
        if merge_end_idx == merge_start_idx + 1 && seg_start.ge(self.blocks[merge_start_idx].start)
        {
            let blk = &mut self.blocks[merge_start_idx];
            let blk_end = blk.end();
            if seg_end.gt(blk_end) {
                let overlap = seg_start.distance_to(blk_end) as usize;
                blk.data.extend_from_slice(&payload[overlap..]);
                self.total_bytes += payload.len() - overlap;
            }
            let new_start = blk.start;
            let new_end = blk.end();
            self.record_recent(new_start, new_end);
            return had_overlap;
        }

        let mut merged = vec![0u8; merged_len];
        for blk in &self.blocks[merge_start_idx..merge_end_idx] {
            let off = merged_start.distance_to(blk.start) as usize;
            merged[off..off + blk.data.len()].copy_from_slice(&blk.data);
        }
        let seg_off = merged_start.distance_to(seg_start) as usize;
        merged[seg_off..seg_off + payload.len()].copy_from_slice(payload);

        self.blocks.splice(
            merge_start_idx..merge_end_idx,
            iter::once(ReassBlock {
                start: merged_start,
                data: merged,
            }),
        );
        self.total_bytes = self.total_bytes - old_bytes + merged_len;
        self.record_recent(merged_start, merged_end);
        had_overlap
    }

    /// Pop any contiguous prefix starting at or before `rcv_nxt` and return it.
    pub(crate) fn pop_contiguous(&mut self, rcv_nxt: SeqNum) -> Option<(SeqNum, Vec<u8>)> {
        let first = self.blocks.first()?;
        if first.start.gt(rcv_nxt) {
            return None;
        }
        let blk = self.blocks.remove(0);
        self.total_bytes = self.total_bytes.saturating_sub(blk.data.len());
        self.prune_recent(blk.end());
        Some((blk.start, blk.data))
    }

    /// Build up to `max_blocks` SACK/D-SACK blocks (RFC 2018 + RFC 2883).
    ///
    /// Normal SACK blocks are strictly above `rcv_nxt` (RFC 2018 §3–4).
    pub(crate) fn build_sack_blocks(
        &mut self,
        rcv_nxt: SeqNum,
        max_blocks: usize,
        out: &mut [(u32, u32); 4],
    ) -> u8 {
        let limit = max_blocks.min(4);
        let mut count = 0usize;
        let mut first_normal_idx = 0usize;

        if let Some((d_left, d_right)) = self.take_dsack()
            && count < limit
        {
            //= references/rfc/rfc2883.txt#section-4
            //# When D-SACK is used, the
            //# first block of the SACK option should be a D-SACK block specifying
            //# the sequence numbers for the duplicate segment that triggers the
            //# acknowledgement.
            //= references/rfc/rfc2883.txt#section-4
            //# Each duplicate contiguous sequence of data received is reported
            //# in at most one D-SACK block.
            out[count] = (d_left.0, d_right.0);
            count += 1;
            first_normal_idx = 1;
            //= references/rfc/rfc2883.txt#section-4
            //# If the D-SACK block reports a duplicate contiguous sequence from
            //# a (possibly larger) block of data in the receiver's data queue above
            //# the cumulative acknowledgement, then the second SACK block in that
            //# SACK option should specify that (possibly larger) block of data.
            // RFC 2883 §4: when the D-SACK range lies inside an OOO block strictly above rcv_nxt,
            // the second SACK block MUST specify that containing OOO block (even when equal).
            if count < limit
                && let Some(blk) = self
                    .blocks
                    .iter()
                    .find(|b| b.start.gt(rcv_nxt) && d_left.ge(b.start) && d_right.le(b.end()))
            {
                out[count] = (blk.start.0, blk.end().0);
                count += 1;
            }
        }

        //= references/rfc/rfc2018.txt#section-4
        //# The first SACK block (i.e., the one immediately following the
        //# kind and length fields in the option) MUST specify the contiguous
        //# block of data containing the segment which triggered this ACK,
        //# unless that segment advanced the Acknowledgment Number field in
        //# the header.
        // Refresh MRU blocks against current live merged intervals strictly above `rcv_nxt`.
        for &(r_start, _) in &self.recent_sack {
            if count >= limit {
                break;
            }
            if let Some(blk) = self
                .blocks
                .iter()
                .find(|b| b.start.gt(rcv_nxt) && r_start.ge(b.start) && r_start.lt(b.end()))
            {
                let edge = (blk.start.0, blk.end().0);
                if !out[first_normal_idx..count].contains(&edge) {
                    out[count] = edge;
                    count += 1;
                }
            }
        }
        for blk in &self.blocks {
            if count >= limit {
                break;
            }
            if !blk.start.gt(rcv_nxt) {
                continue;
            }
            let edge = (blk.start.0, blk.end().0);
            if !out[first_normal_idx..count].contains(&edge) {
                out[count] = edge;
                count += 1;
            }
        }
        count as u8
    }

    pub(crate) fn clear(&mut self) {
        self.blocks.clear();
        self.recent_sack.clear();
        self.pending_dsack = None;
        self.total_bytes = 0;
    }

    fn record_recent(&mut self, left: SeqNum, right: SeqNum) {
        self.recent_sack
            .retain(|&(l, r)| !(l.ge(left) && r.le(right)));
        self.recent_sack.insert(0, (left, right));
        self.recent_sack.truncate(8);
    }

    fn prune_recent(&mut self, new_rcv_nxt: SeqNum) {
        self.recent_sack.retain(|&(_, r)| r.gt(new_rcv_nxt));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc9293.txt#section-3.10.7.4
    //= type=test
    //# Segments with higher
    //# beginning sequence numbers SHOULD be held for later
    //# processing (SHLD-31).
    #[test]
    fn reassembly_merges_overlaps_orders_mru_sack_and_emits_dsack() {
        let mut q = ReassemblyQueue::new(64 * 1024);
        let rcv_nxt = SeqNum(1000);

        assert!(!q.insert(rcv_nxt, SeqNum(3000), b"cccc", usize::MAX));
        assert!(!q.insert(rcv_nxt, SeqNum(2000), b"bbbb", usize::MAX));
        let mut sack = [(0, 0); 4];
        let n = q.build_sack_blocks(rcv_nxt, 3, &mut sack);
        assert_eq!(n, 2);
        //= references/rfc/rfc2018.txt#section-4
        //= type=test
        //# The first SACK block (i.e., the one immediately following the
        //# kind and length fields in the option) MUST specify the contiguous
        //# block of data containing the segment which triggered this ACK,
        //# unless that segment advanced the Acknowledgment Number field in
        //# the header.
        // Most recently received block (2000..2004) MUST come first per RFC 2018 §4.
        assert_eq!(sack[0], (2000, 2004));
        assert_eq!(sack[1], (3000, 3004));

        //= references/rfc/rfc2883.txt#section-4
        //= type=test
        //# When D-SACK is used, the
        //# first block of the SACK option should be a D-SACK block specifying
        //# the sequence numbers for the duplicate segment that triggers the
        //# acknowledgement.
        //= references/rfc/rfc2883.txt#section-4
        //= type=test
        //# If the D-SACK block reports a duplicate contiguous sequence from
        //# a (possibly larger) block of data in the receiver's data queue above
        //# the cumulative acknowledgement, then the second SACK block in that
        //# SACK option should specify that (possibly larger) block of data.
        // Exact OOO duplicate triggers RFC 2883 §4 D-SACK: block 0 is duplicate range,
        // block 1 is the containing OOO block (equal for exact dup), block 2 is next OOO block.
        assert!(q.insert(rcv_nxt, SeqNum(2000), b"bbbb", usize::MAX));
        let n = q.build_sack_blocks(rcv_nxt, 3, &mut sack);
        assert_eq!(n, 3);
        assert_eq!(sack[0], (2000, 2004));
        assert_eq!(sack[1], (2000, 2004));
        assert_eq!(sack[2], (3000, 3004));

        //= references/rfc/rfc2883.txt#section-4
        //= type=test
        //# Each duplicate contiguous sequence of data received is reported
        //# in at most one D-SACK block.
        let n_repeat = q.build_sack_blocks(rcv_nxt, 3, &mut sack);
        assert_eq!(n_repeat, 2);
        assert_eq!(sack[0], (2000, 2004));
        assert_eq!(sack[1], (3000, 3004));

        // Bridging segment merges 1000..2000 + 2000..2004 into one contiguous delivery.
        assert!(!q.insert(rcv_nxt, SeqNum(1000), &vec![b'a'; 1000], usize::MAX));
        let (start, data) = q.pop_contiguous(rcv_nxt).unwrap();
        assert_eq!(start, SeqNum(1000));
        assert_eq!(data.len(), 1004);
        assert_eq!(&data[1000..], b"bbbb");
    }

    #[test]
    fn reassembly_handles_sequence_wrap_and_respects_conn_and_worker_budgets() {
        let mut q = ReassemblyQueue::new(16 * 1024);
        let rcv_nxt = SeqNum(u32::MAX - 500);
        let s1 = rcv_nxt.wrapping_add(1000);
        assert!(!q.insert(rcv_nxt, s1, &vec![0x11; 8000], 10_000));
        assert_eq!(q.buffered_bytes(), 8000);
        // Worker only has 2000 bytes remaining even though per-connection cap allows 8384 more.
        let s2 = rcv_nxt.wrapping_add(12000);
        assert!(!q.insert(rcv_nxt, s2, &vec![0x22; 10000], 2000));
        assert_eq!(q.buffered_bytes(), 10_000);
    }
}
