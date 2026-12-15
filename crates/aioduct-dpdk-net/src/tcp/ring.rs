/// Safe bounded circular byte buffer with lazy backing allocation.
///
/// Advertises its full `max_capacity` from creation so TCP flow-control windows
/// stay accurate while keeping idle or small connections lightweight.
#[derive(Debug)]
pub(crate) struct ByteRing {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    max_capacity: usize,
}

impl ByteRing {
    pub(crate) fn new(max_capacity: usize) -> Self {
        Self {
            buf: Vec::new(),
            head: 0,
            len: 0,
            max_capacity: max_capacity.max(1024),
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.max_capacity
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn free_space(&self) -> usize {
        self.max_capacity.saturating_sub(self.len)
    }

    fn ensure_backing(&mut self, needed_len: usize) {
        if needed_len <= self.buf.len() {
            return;
        }
        let target = needed_len.min(self.max_capacity);
        let initial = self.max_capacity.min(64 * 1024);
        let mut new_cap = if self.buf.is_empty() {
            initial.max(target)
        } else {
            self.buf.len().saturating_mul(2).max(target)
        };
        new_cap = new_cap.min(self.max_capacity);

        let mut new_buf = vec![0u8; new_cap];
        if self.len > 0 {
            let (first, second) = self.as_slices();
            new_buf[..first.len()].copy_from_slice(first);
            new_buf[first.len()..first.len() + second.len()].copy_from_slice(second);
        }
        self.buf = new_buf;
        self.head = 0;
    }

    /// Borrow up to two contiguous slices representing all buffered bytes in order.
    pub(crate) fn as_slices(&self) -> (&[u8], &[u8]) {
        if self.len == 0 || self.buf.is_empty() {
            return (&[], &[]);
        }
        let cap = self.buf.len();
        let first_len = (cap - self.head).min(self.len);
        let second_len = self.len - first_len;
        (
            &self.buf[self.head..self.head + first_len],
            &self.buf[..second_len],
        )
    }

    /// Append as many bytes from `src` as fit within `max_capacity`, returning bytes written.
    pub(crate) fn write(&mut self, src: &[u8]) -> usize {
        let avail = self.free_space();
        let take = src.len().min(avail);
        if take == 0 {
            return 0;
        }
        self.ensure_backing(self.len + take);
        let cap = self.buf.len();
        let tail = (self.head + self.len) % cap;
        let first = (cap - tail).min(take);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        let rem = take - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&src[first..take]);
        }
        self.len += take;
        take
    }

    /// Consume `count` bytes from the front of the ring.
    pub(crate) fn advance(&mut self, count: usize) {
        let drop_n = count.min(self.len);
        if drop_n == 0 {
            return;
        }
        self.len -= drop_n;
        if self.len == 0 {
            self.head = 0;
        } else {
            self.head = (self.head + drop_n) % self.buf.len();
        }
    }

    /// Copy up to `dst.len()` bytes out of the front of the ring and advance.
    #[cfg(test)]
    pub(crate) fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let take = dst.len().min(self.len);
        if take == 0 {
            return 0;
        }
        let (first, second) = self.as_slices();
        let n1 = first.len().min(take);
        dst[..n1].copy_from_slice(&first[..n1]);
        let n2 = take - n1;
        if n2 > 0 {
            dst[n1..take].copy_from_slice(&second[..n2]);
        }
        self.advance(take);
        take
    }

    /// Drain up to `max_bytes` into `out` (appending to `out`) and return bytes moved.
    pub(crate) fn drain_into_vec(&mut self, out: &mut Vec<u8>, max_bytes: usize) -> usize {
        let take = max_bytes.min(self.len);
        if take == 0 {
            return 0;
        }
        out.reserve(take);
        let (first, second) = self.as_slices();
        let n1 = first.len().min(take);
        out.extend_from_slice(&first[..n1]);
        let n2 = take - n1;
        if n2 > 0 {
            out.extend_from_slice(&second[..n2]);
        }
        self.advance(take);
        take
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_ring_wraps_grows_and_preserves_order() {
        let mut ring = ByteRing::new(256 * 1024);
        assert_eq!(ring.free_space(), 256 * 1024);

        let chunk1: Vec<u8> = (0..50_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(ring.write(&chunk1), 50_000);

        let mut out1 = vec![0u8; 40_000];
        assert_eq!(ring.read_into(&mut out1), 40_000);
        assert_eq!(out1, chunk1[..40_000]);

        // Write past initial 64 KiB backing to force wrap + lazy growth.
        let chunk2: Vec<u8> = (0..120_000).map(|i| ((i * 7) % 241) as u8).collect();
        assert_eq!(ring.write(&chunk2), 120_000);
        assert_eq!(ring.len(), 130_000);

        let mut combined = Vec::new();
        assert_eq!(ring.drain_into_vec(&mut combined, 130_000), 130_000);
        assert_eq!(&combined[..10_000], &chunk1[40_000..]);
        assert_eq!(&combined[10_000..], &chunk2[..]);
        assert!(ring.is_empty());
    }

    #[test]
    fn byte_ring_respects_max_capacity() {
        let mut ring = ByteRing::new(2048);
        let data = vec![0x5a; 4096];
        assert_eq!(ring.write(&data), 2048);
        assert_eq!(ring.free_space(), 0);
        assert_eq!(ring.write(&data), 0);
    }
}
