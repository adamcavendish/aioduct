//! RFC 7541 Appendix B Huffman encoder and compile-time 4-bit nibble DFA decoder.

use super::HpackRejection;

const EOS_SYMBOL: usize = 256;
const NUM_SYMBOLS: usize = 257;
const NUM_TRIE_NODES: usize = 513;
const NUM_DFA_STATES: usize = 256;

const FLAG_EMIT: u8 = 0x01;
const FLAG_ACCEPT: u8 = 0x02;
const FLAG_FAIL: u8 = 0x04;

/// RFC 7541 Appendix B canonical Huffman code table `(code, bit_len)` for
/// byte symbols `0..=255` followed by `EOS` at index `256`.
const ENCODE_TABLE: [(u32, u8); NUM_SYMBOLS] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

/// Compact 256-byte bit-length table derived from `ENCODE_TABLE` for fast
/// L1-resident `encoded_len` scans.
const ENCODE_BIT_LENS: [u8; 256] = {
    let mut lens = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        lens[i] = ENCODE_TABLE[i].1;
        i += 1;
    }
    lens
};

#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct Transition {
    next: u8,
    sym: u8,
    flags: u8,
    _pad: u8,
}

impl Transition {
    const EMPTY: Self = Self {
        next: 0,
        sym: 0,
        flags: 0,
        _pad: 0,
    };
}

/// Build the exact 256-state 4-bit nibble DFA directly from `ENCODE_TABLE` at
/// compile time. Every code in RFC 7541 Appendix B is at least 5 bits long, so
/// one 4-bit nibble can emit at most one symbol.
const fn build_decode_table() -> [[Transition; 16]; NUM_DFA_STATES] {
    const NONE: u16 = u16::MAX;
    let mut left = [NONE; NUM_TRIE_NODES];
    let mut right = [NONE; NUM_TRIE_NODES];
    let mut leaf = [NONE; NUM_TRIE_NODES];
    let mut node_count: usize = 1;

    // 1. Insert all 257 symbols into the binary trie.
    let mut sym: usize = 0;
    while sym < NUM_SYMBOLS {
        let (code, bit_len) = ENCODE_TABLE[sym];
        let mut cur: usize = 0;
        let mut bit_idx: u8 = bit_len;
        while bit_idx > 0 {
            bit_idx -= 1;
            let bit = (code >> bit_idx) & 1;
            let next = if bit == 0 { left[cur] } else { right[cur] };
            cur = if next == NONE {
                let allocated = node_count;
                node_count += 1;
                if bit == 0 {
                    left[cur] = allocated as u16;
                } else {
                    right[cur] = allocated as u16;
                }
                allocated
            } else {
                next as usize
            };
        }
        leaf[cur] = sym as u16;
        sym += 1;
    }

    // 2. Map every internal trie node (exactly 256) to a compact state ID 0..=255.
    let mut node_to_state = [NONE; NUM_TRIE_NODES];
    let mut state_to_node = [0u16; NUM_DFA_STATES];
    let mut state_count: usize = 0;
    let mut idx: usize = 0;
    while idx < node_count {
        if leaf[idx] == NONE {
            node_to_state[idx] = state_count as u16;
            state_to_node[state_count] = idx as u16;
            state_count += 1;
        }
        idx += 1;
    }
    assert!(state_count == NUM_DFA_STATES);

    // 3. Mark valid end-of-string padding nodes: root plus 1..=7 consecutive
    //    `1` bits (the most significant bits of the 30-bit EOS symbol).
    let mut accept = [false; NUM_TRIE_NODES];
    accept[0] = true;
    let mut pad_cur: usize = 0;
    let mut depth: usize = 0;
    while depth < 7 {
        pad_cur = right[pad_cur] as usize;
        accept[pad_cur] = true;
        depth += 1;
    }

    // 4. Populate every (state, nibble) transition.
    let mut table = [[Transition::EMPTY; 16]; NUM_DFA_STATES];
    let mut st: usize = 0;
    while st < NUM_DFA_STATES {
        let start_node = state_to_node[st] as usize;
        let mut nibble: u8 = 0;
        while nibble < 16 {
            let mut cur = start_node;
            let mut emitted: u16 = NONE;
            let mut failed = false;
            let mut shift: u8 = 4;
            while shift > 0 {
                shift -= 1;
                let bit = (nibble >> shift) & 1;
                cur = if bit == 0 {
                    left[cur] as usize
                } else {
                    right[cur] as usize
                };
                if leaf[cur] != NONE {
                    let s = leaf[cur] as usize;
                    if s == EOS_SYMBOL {
                        failed = true;
                        break;
                    }
                    assert!(emitted == NONE);
                    emitted = s as u16;
                    cur = 0;
                }
            }
            table[st][nibble as usize] = if failed {
                Transition {
                    next: 0,
                    sym: 0,
                    flags: FLAG_FAIL,
                    _pad: 0,
                }
            } else {
                let mut flags = 0u8;
                let sym_byte = if emitted != NONE {
                    flags |= FLAG_EMIT;
                    emitted as u8
                } else {
                    0
                };
                if accept[cur] {
                    flags |= FLAG_ACCEPT;
                }
                Transition {
                    next: node_to_state[cur] as u8,
                    sym: sym_byte,
                    flags,
                    _pad: 0,
                }
            };
            nibble += 1;
        }
        st += 1;
    }

    table
}

static DECODE_TABLE: [[Transition; 16]; NUM_DFA_STATES] = build_decode_table();

#[cfg(test)]
pub(super) fn verify_runtime_table_matches_static() {
    let runtime = build_decode_table();
    for state in 0..NUM_DFA_STATES {
        for nibble in 0..16 {
            let a = runtime[state][nibble];
            let b = DECODE_TABLE[state][nibble];
            assert_eq!((a.next, a.sym, a.flags), (b.next, b.sym, b.flags));
        }
    }
}

/// Return the exact Huffman-encoded byte length of `input`.
#[inline]
pub(crate) fn encoded_len(input: &[u8]) -> usize {
    let mut bits: usize = 0;
    for &byte in input {
        bits += usize::from(ENCODE_BIT_LENS[usize::from(byte)]);
    }
    bits.div_ceil(8)
}

//= references/rfc/rfc7541.txt#section-5.2
//# As the Huffman-encoded data doesn't always end at an octet boundary,
//# some padding is inserted after it, up to the next octet boundary.  To
//# prevent this padding from being misinterpreted as part of the string
//# literal, the most significant bits of the code corresponding to the
//# EOS (end-of-string) symbol are used.
/// Huffman-encode `input` directly into `out`.
pub(crate) fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &byte in input {
        let (code, len) = ENCODE_TABLE[usize::from(byte)];
        let len = u32::from(len);
        // `bits <= 31` before adding `len <= 30`, so `bits <= 61 < 64` and
        // flushing 32 bits at a time never overflows `acc`.
        acc = (acc << len) | u64::from(code);
        bits += len;
        if bits >= 32 {
            bits -= 32;
            out.extend_from_slice(&((acc >> bits) as u32).to_be_bytes());
        }
    }

    while bits >= 8 {
        bits -= 8;
        out.push((acc >> bits) as u8);
    }

    if bits > 0 {
        let pad = 8 - bits;
        let final_byte = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
        out.push(final_byte);
    }
}

/// Outcome of bounded RFC 7541 Appendix B Huffman decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HuffmanDecodeStatus {
    /// The entire input decoded cleanly within `max_output`.
    Complete,
    /// Decoding stopped early because the next byte would exceed `max_output`.
    LimitExceeded,
}

//= references/rfc/rfc7541.txt#section-5.2
//# Upon decoding, an incomplete code at the end of the encoded data is
//# to be considered as padding and discarded.  A padding strictly longer
//# than 7 bits MUST be treated as a decoding error.  A padding not
//# corresponding to the most significant bits of the code for the EOS
//# symbol MUST be treated as a decoding error.  A Huffman-encoded string
//# literal containing the EOS symbol MUST be treated as a decoding
//# error.
/// Huffman-decode `input` into a reusable `out` buffer, returning
/// [`HpackRejection::InvalidHuffman`] on EOS or invalid padding.
pub(crate) fn decode_into(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackRejection> {
    let _ = decode_into_bounded(input, out, usize::MAX)?;
    Ok(())
}

/// Huffman-decode `input` into a reusable `out` buffer without allowing the
/// decoded output to exceed `max_output` bytes.
///
/// Returns [`HuffmanDecodeStatus::Complete`] on complete decoding within
/// `max_output`, [`HuffmanDecodeStatus::LimitExceeded`] as soon as emitting
/// the next decoded octet would exceed `max_output`, or
/// `Err(HpackRejection::InvalidHuffman)` on EOS or invalid padding.
pub(crate) fn decode_into_bounded(
    input: &[u8],
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<HuffmanDecodeStatus, HpackRejection> {
    out.clear();
    // Every RFC 7541 Appendix B Huffman code is at least 5 bits long, so
    // `input.len()` octets (`8 * input.len()` bits) can emit at most
    // `(input.len() * 8) / 5` decoded bytes. Cap the pre-reservation by
    // `max_output` so expanded wire inputs cannot over-allocate scratch memory.
    let upper_bound = (input.len().saturating_mul(8) / 5).min(max_output);
    out.reserve(upper_bound);
    let mut state: usize = 0;
    let mut accept = true;

    for &byte in input {
        let hi = DECODE_TABLE[state][usize::from(byte >> 4)];
        if (hi.flags & FLAG_FAIL) != 0 {
            return Err(HpackRejection::InvalidHuffman);
        }
        if (hi.flags & FLAG_EMIT) != 0 {
            if out.len() >= max_output {
                return Ok(HuffmanDecodeStatus::LimitExceeded);
            }
            out.push(hi.sym);
        }
        state = usize::from(hi.next);

        let lo = DECODE_TABLE[state][usize::from(byte & 0x0f)];
        if (lo.flags & FLAG_FAIL) != 0 {
            return Err(HpackRejection::InvalidHuffman);
        }
        if (lo.flags & FLAG_EMIT) != 0 {
            if out.len() >= max_output {
                return Ok(HuffmanDecodeStatus::LimitExceeded);
            }
            out.push(lo.sym);
        }
        state = usize::from(lo.next);
        accept = (lo.flags & FLAG_ACCEPT) != 0;
    }

    if !accept {
        return Err(HpackRejection::InvalidHuffman);
    }
    Ok(HuffmanDecodeStatus::Complete)
}

/// Huffman-decode `input`, returning a freshly allocated `Vec<u8>`.
#[cfg(any(test, feature = "__fuzz"))]
pub(super) fn decode(input: &[u8]) -> Result<Vec<u8>, HpackRejection> {
    let mut out = Vec::new();
    decode_into(input, &mut out)?;
    Ok(out)
}
