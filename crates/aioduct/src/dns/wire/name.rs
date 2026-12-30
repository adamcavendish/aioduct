use std::cmp::Ordering;
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};

use super::header::HEADER_LEN;
use crate::dns::{DnsError, DnsWireKind};

/// Maximum length of a single DNS label in octets (RFC 1035 §2.3.4).
pub(crate) const MAX_LABEL_LEN: usize = 63;

/// Maximum uncompressed wire length of a DNS domain name, including length
/// octets and the terminating root octet (RFC 1035 §2.3.4).
pub(crate) const MAX_NAME_WIRE_LEN: usize = 255;

/// Upper bound on compression pointer hops followed while decoding one name.
pub(crate) const MAX_COMPRESSION_HOPS: usize = 128;

const LABEL_TYPE_MASK: u8 = 0b1100_0000;
const LABEL_TYPE_NORMAL: u8 = 0b0000_0000;
const LABEL_TYPE_POINTER: u8 = 0b1100_0000;

/// Validated DNS domain name stored in uncompressed wire format.
///
/// Preserves the exact label octets and original ASCII letter case (required
/// for DNS 0x20 query/response matching and RFC 4343 §4 preservation), while
/// [`PartialEq`], [`Eq`], and [`Hash`] compare names canonically using
/// ASCII-only case folding (RFC 1035 §3.1, RFC 4343 §3).
#[derive(Clone)]
pub(crate) struct Name {
    wire: Box<[u8]>,
}

impl Name {
    /// Return the DNS root domain name (`.`).
    pub(crate) fn root() -> Self {
        Self {
            wire: Box::new([0]),
        }
    }

    /// Parse an ASCII dotted domain name (with optional trailing `.`).
    ///
    /// Preserves original ASCII letter case for 0x20 query encoding. Rejects
    /// empty input, non-ASCII characters, empty labels (`..`, leading `.`),
    /// labels exceeding 63 octets, and total wire names exceeding 255 octets.
    pub(crate) fn from_ascii(input: &str) -> Result<Self, DnsError> {
        if input.is_empty() {
            return Err(DnsError::Wire(DnsWireKind::EmptyName));
        }
        if !input
            .bytes()
            .all(|byte| (0x21..=0x7E).contains(&byte) && byte != b'\\')
        {
            return Err(DnsError::Wire(DnsWireKind::InvalidAsciiName));
        }
        if input == "." {
            return Ok(Self::root());
        }

        let trimmed = input.strip_suffix('.').unwrap_or(input);
        if trimmed.is_empty() {
            return Err(DnsError::Wire(DnsWireKind::EmptyLabel));
        }

        let mut buf = [0u8; MAX_NAME_WIRE_LEN];
        let mut len = 0usize;
        for label in trimmed.split('.') {
            let bytes = label.as_bytes();
            if bytes.is_empty() {
                return Err(DnsError::Wire(DnsWireKind::EmptyLabel));
            }
            len = push_wire_label(&mut buf, len, bytes)?;
        }

        finalize_wire_name(&mut buf, len)
    }

    /// Construct a domain name from arbitrary binary label octets (RFC 2181 §11).
    ///
    /// An empty iterator produces the root domain (`.`). Each label must have
    /// length `1..=63` and the full wire encoding must not exceed 255 octets.
    pub(crate) fn from_labels<'a>(
        labels: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, DnsError> {
        let mut buf = [0u8; MAX_NAME_WIRE_LEN];
        let mut len = 0usize;
        for label in labels {
            if label.is_empty() {
                return Err(DnsError::Wire(DnsWireKind::EmptyLabel));
            }
            len = push_wire_label(&mut buf, len, label)?;
        }
        finalize_wire_name(&mut buf, len)
    }

    /// Decode a possibly compressed DNS wire name starting at `offset` within
    /// `packet`, restricting unjumped bytes to `offset..max_end`.
    ///
    /// Returns `(decoded_name, next_offset)` where `next_offset` points to the
    /// byte immediately following the name in the outer stream (after the first
    /// compression pointer if compressed, or after the terminating `0x00` root
    /// octet if uncompressed).
    ///
    /// Enforces strictly decreasing backward-only compression pointer targets
    /// (`HEADER_LEN <= target < current_run_start`) plus a hop cap so pointer
    /// loops and overlapping jumps are impossible, with zero heap allocation on
    /// malformed input.
    pub(crate) fn decode_wire(
        packet: &[u8],
        offset: usize,
        max_end: usize,
    ) -> Result<(Self, usize), DnsError> {
        let max_end = max_end.min(packet.len());
        if offset >= max_end {
            return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
        }

        let mut buf = [0u8; MAX_NAME_WIRE_LEN];
        let mut out_len = 0usize;

        let mut cursor = offset;
        let mut upper_bound = max_end;
        let mut ptr_limit = offset;
        let mut consumed_end: Option<usize> = None;
        let mut hops = 0usize;

        loop {
            if cursor >= upper_bound {
                return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
            }
            let len_byte = packet[cursor];
            match len_byte & LABEL_TYPE_MASK {
                LABEL_TYPE_NORMAL => {
                    if len_byte == 0 {
                        let next_offset = consumed_end.unwrap_or(cursor + 1);
                        let name = finalize_wire_name(&mut buf, out_len)?;
                        return Ok((name, next_offset));
                    }

                    let label_len = usize::from(len_byte);
                    let data_start = cursor + 1;
                    let data_end = data_start
                        .checked_add(label_len)
                        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
                    if data_end > upper_bound {
                        return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
                    }

                    out_len = push_wire_label(&mut buf, out_len, &packet[data_start..data_end])?;
                    cursor = data_end;
                }
                LABEL_TYPE_POINTER => {
                    //= references/rfc/rfc1035.txt#section-4.1.4
                    //# Programs are free to avoid using pointers in messages they generate,
                    //# although this will reduce datagram capacity, and may cause truncation.
                    //# However all programs are required to understand arriving messages that
                    //# contain pointers.
                    let ptr_end = cursor
                        .checked_add(2)
                        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
                    if ptr_end > upper_bound {
                        return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
                    }
                    let second = packet[cursor + 1];
                    let target =
                        (usize::from(len_byte & !LABEL_TYPE_MASK) << 8) | usize::from(second);

                    if target >= packet.len() {
                        return Err(DnsError::Wire(DnsWireKind::CompressionPointerOutOfBounds {
                            from: cursor,
                            target,
                            packet_len: packet.len(),
                        }));
                    }
                    if target < HEADER_LEN || target >= ptr_limit {
                        return Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
                            from: cursor,
                            target,
                        }));
                    }

                    hops += 1;
                    if hops > MAX_COMPRESSION_HOPS {
                        return Err(DnsError::Wire(DnsWireKind::CompressionDepthExceeded {
                            max_hops: MAX_COMPRESSION_HOPS,
                        }));
                    }

                    if consumed_end.is_none() {
                        consumed_end = Some(ptr_end);
                    }
                    upper_bound = ptr_limit;
                    ptr_limit = target;
                    cursor = target;
                }
                _ => {
                    return Err(DnsError::Wire(DnsWireKind::InvalidLabelType {
                        byte: len_byte,
                        offset: cursor,
                    }));
                }
            }
        }
    }

    /// Decode an uncompressed DNS wire name starting at `offset` within
    /// `packet`, restricting reads to `offset..max_end` and rejecting any
    /// compression pointer (RFC 3597 §4, RFC 9460 §2.2).
    pub(crate) fn decode_wire_uncompressed(
        packet: &[u8],
        offset: usize,
        max_end: usize,
    ) -> Result<(Self, usize), DnsError> {
        let max_end = max_end.min(packet.len());
        if offset >= max_end {
            return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
        }

        let mut buf = [0u8; MAX_NAME_WIRE_LEN];
        let mut out_len = 0usize;
        let mut cursor = offset;

        loop {
            if cursor >= max_end {
                return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
            }
            let len_byte = packet[cursor];
            match len_byte & LABEL_TYPE_MASK {
                LABEL_TYPE_NORMAL => {
                    if len_byte == 0 {
                        let name = finalize_wire_name(&mut buf, out_len)?;
                        return Ok((name, cursor + 1));
                    }

                    let label_len = usize::from(len_byte);
                    let data_start = cursor + 1;
                    let data_end = data_start
                        .checked_add(label_len)
                        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
                    if data_end > max_end {
                        return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
                    }

                    out_len = push_wire_label(&mut buf, out_len, &packet[data_start..data_end])?;
                    cursor = data_end;
                }
                LABEL_TYPE_POINTER => {
                    //= references/rfc/rfc9460.txt#section-2.2
                    //# *  the uncompressed, fully qualified TargetName, represented as a
                    //#    sequence of length-prefixed labels per Section 3.1 of [RFC1035].
                    return Err(DnsError::Wire(DnsWireKind::CompressedNameNotAllowed {
                        offset: cursor,
                    }));
                }
                _ => {
                    return Err(DnsError::Wire(DnsWireKind::InvalidLabelType {
                        byte: len_byte,
                        offset: cursor,
                    }));
                }
            }
        }
    }

    /// Append this domain name in uncompressed wire format (preserving ASCII
    /// case) to `out`.
    pub(crate) fn encode_uncompressed(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.wire);
    }

    /// Append this domain name in canonical DNSSEC wire format: uncompressed
    /// with all ASCII uppercase letters (`0x41..=0x5A`) replaced by lowercase
    /// (`0x61..=0x7A`, RFC 4034 §6.2).
    pub(crate) fn encode_lowercase_uncompressed(&self, out: &mut Vec<u8>) {
        append_wire_lowercased(&self.wire, out);
    }

    /// Return the underlying uncompressed wire bytes ending with `0x00`.
    pub(crate) fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Return `true` if this name is the root domain (`.`).
    pub(crate) fn is_root(&self) -> bool {
        self.wire.len() == 1 && self.wire[0] == 0
    }

    /// Iterate over each non-root label octet slice from leftmost to rightmost.
    pub(crate) fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.wire,
            pos: 0,
        }
    }

    /// Count the number of non-root labels in this domain name.
    pub(crate) fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// Count the non-root labels excluding a leading wildcard label (`"*"`) if
    /// present, as required for the RRSIG `Labels` field (RFC 4034 §3.1.3).
    ///
    /// For example, `"www.example.com."` has `3`, `"*.example.com."` has `2`,
    /// `"*."` has `0`, and `"."` has `0`.
    pub(crate) fn dnssec_label_count(&self) -> usize {
        //= references/rfc/rfc4034.txt#section-3.1.3
        //# The value of the Labels field MUST NOT count either the null (root)
        //# label that terminates the owner name or the wildcard label (if
        //# present).  The value of the Labels field MUST be less than or equal
        //# to the number of labels in the RRSIG owner name.  For example,
        //# "www.example.com." has a Labels field value of 3, and
        //# "*.example.com." has a Labels field value of 2.  Root (".") has a
        //# Labels field value of 0.
        let mut iter = self.labels();
        let Some(first) = iter.next() else {
            return 0;
        };
        let rest = iter.count();
        if first == b"*" { rest } else { rest + 1 }
    }

    /// Reconstruct the canonical (ASCII-lowercased) signed owner name for an
    /// RRSIG whose `Labels` field is `labels` (RFC 4034 §§3.1.3, 6.2,
    /// RFC 4035 §5.3.2).
    ///
    /// Returns:
    /// - `None` if `labels` exceeds [`Self::dnssec_label_count`],
    /// - `Some(self.to_lowercase())` when `labels == self.dnssec_label_count()`
    ///   (covering exact owner matches and literal wildcard owners such as
    ///   `"*.example.com."` with `labels == 2`),
    /// - `Some("*.<rightmost `labels` labels>")` (ASCII-lowercased) when
    ///   `labels < self.dnssec_label_count()`.
    pub(crate) fn canonical_owner_for_rrsig_labels(&self, labels: u8) -> Option<Self> {
        //= references/rfc/rfc4034.txt#section-6.2
        //# 2.  all uppercase US-ASCII letters in the owner name of the RR are
        //#     replaced by the corresponding lowercase US-ASCII letters;
        //
        //= references/rfc/rfc4035.txt#section-5.3.2
        //# if rrsig_labels = fqdn_labels,
        //#     name = fqdn
        //#
        //# if rrsig_labels < fqdn_labels,
        //#    name = "*." | the rightmost rrsig_label labels of the
        //#                  fqdn
        //#
        //# if rrsig_labels > fqdn_labels
        //#    the RRSIG RR did not pass the necessary validation
        //#    checks and MUST NOT be used to authenticate this
        //#    RRset.
        let effective_labels = self.dnssec_label_count();
        let target_labels = usize::from(labels);
        if target_labels > effective_labels {
            return None;
        }
        if target_labels == effective_labels {
            return Some(self.to_lowercase());
        }

        // Skip leftmost labels until exactly `target_labels` non-root labels remain.
        let skip = self.label_count() - target_labels;
        let pos = advance_wire_labels(&self.wire, skip)?;

        // Prepend the 2-octet wildcard label `[1, b'*']` to the lowercased
        // suffix. Because `skip >= 1` dropped at least 2 wire octets, the
        // resulting wire length never exceeds `self.wire.len() <= 255`.
        let suffix = &self.wire[pos..];
        let mut wire = Vec::with_capacity(2 + suffix.len());
        wire.push(1);
        wire.push(b'*');
        append_wire_lowercased(suffix, &mut wire);
        Some(Self {
            wire: wire.into_boxed_slice(),
        })
    }

    /// Compare two domain names in RFC 4034 §6.1 canonical DNS name order:
    /// rightmost (most significant) label first, left-justified unsigned octet
    /// comparison with ASCII uppercase folded to lowercase, and absence of an
    /// octet or label sorting before any present octet or label.
    pub(crate) fn cmp_canonical(&self, other: &Self) -> Ordering {
        //= references/rfc/rfc4034.txt#section-6.1
        //# For the purposes of DNS security, owner names are ordered by treating
        //# individual labels as unsigned left-justified octet strings.  The
        //# absence of a octet sorts before a zero value octet, and uppercase
        //# US-ASCII letters are treated as if they were lowercase US-ASCII
        //# letters.
        //
        //= references/rfc/rfc4034.txt#section-6.1
        //# To compute the canonical ordering of a set of DNS names, start by
        //# sorting the names according to their most significant (rightmost)
        //# labels.  For names in which the most significant label is identical,
        //# continue sorting according to their next most significant label, and
        //# so forth.
        // A valid 255-octet DNS wire name contains at most `(255 - 1) / 2 = 127`
        // non-root labels, so fixed stack arrays avoid heap allocation.
        let mut lhs_labels: [&[u8]; 128] = [&[]; 128];
        let mut lhs_len = 0usize;
        for (slot, label) in lhs_labels.iter_mut().zip(self.labels()) {
            *slot = label;
            lhs_len += 1;
        }

        let mut rhs_labels: [&[u8]; 128] = [&[]; 128];
        let mut rhs_len = 0usize;
        for (slot, label) in rhs_labels.iter_mut().zip(other.labels()) {
            *slot = label;
            rhs_len += 1;
        }

        for (&lhs, &rhs) in lhs_labels[..lhs_len]
            .iter()
            .rev()
            .zip(rhs_labels[..rhs_len].iter().rev())
        {
            for (&a, &b) in lhs.iter().zip(rhs.iter()) {
                match a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()) {
                    Ordering::Equal => continue,
                    non_eq => return non_eq,
                }
            }
            match lhs.len().cmp(&rhs.len()) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }

        lhs_len.cmp(&rhs_len)
    }

    /// Return an ASCII-lowercased copy of this domain name (RFC 4343 §3).
    pub(crate) fn to_lowercase(&self) -> Self {
        from_wire_slice_lowercased(&self.wire)
    }

    /// Apply deterministic DNS 0x20 case randomization to ASCII alphabetic octets
    /// using successive bits from `entropy`.
    ///
    /// Non-alphabetic bytes and label lengths are left untouched. When
    /// `entropy` has fewer bits than ASCII letters, the bit index wraps cleanly
    /// across `entropy` (or preserves the original case if `entropy` is empty).
    pub(crate) fn apply_0x20_bits(&self, entropy: &[u8]) -> Self {
        if entropy.is_empty() {
            return self.clone();
        }
        let mut out = self.wire.clone();
        let mut pos = 0usize;
        let mut bit_idx = 0usize;
        let total_bits = entropy.len().saturating_mul(8);

        while pos < out.len() {
            let label_len = usize::from(out[pos]);
            if label_len == 0 {
                break;
            }
            let start = pos + 1;
            let end = start + label_len;
            for byte in &mut out[start..end] {
                if byte.is_ascii_alphabetic() {
                    let wrapped = bit_idx % total_bits;
                    let upper = ((entropy[wrapped / 8] >> (wrapped % 8)) & 1) != 0;
                    *byte = if upper {
                        byte.to_ascii_uppercase()
                    } else {
                        byte.to_ascii_lowercase()
                    };
                    bit_idx = bit_idx.wrapping_add(1);
                }
            }
            pos = end;
        }
        Self { wire: out }
    }

    /// Compare two domain names canonically using ASCII-only case folding
    /// (RFC 1035 §3.1, RFC 4343 §3).
    pub(crate) fn eq_ignore_ascii_case(&self, other: &Self) -> bool {
        //= references/rfc/rfc4343.txt#section-3
        //# According to the original DNS design decision, comparisons on name
        //# lookup for DNS queries should be case insensitive [STD13].  That is
        //# to say, a lookup string octet with a value in the inclusive range
        //# from 0x41 to 0x5A, the uppercase ASCII letters, MUST match the
        //# identical value and also match the corresponding value in the
        //# inclusive range from 0x61 to 0x7A, the lowercase ASCII letters.  A
        //# lookup string octet with a lowercase ASCII letter value MUST
        //# similarly match the identical value and also match the corresponding
        //# value in the uppercase ASCII letter range.
        wire_eq_ignore_ascii_case(&self.wire, &other.wire)
    }

    /// Compare two domain names byte-for-byte, preserving exact ASCII letter
    /// case for DNS 0x20 response matching.
    pub(crate) fn eq_exact_case(&self, other: &Self) -> bool {
        self.wire == other.wire
    }

    /// Return `true` when `self` is an enclosing zone of (or equal to)
    /// `target`, matching whole labels ASCII case-insensitively (RFC 1034 §3.1,
    /// RFC 2308 §5).
    pub(crate) fn zone_of(&self, target: &Self) -> bool {
        if self.is_root() {
            return true;
        }
        if self.wire.len() > target.wire.len() {
            return false;
        }

        let mut pos = 0usize;
        while pos < target.wire.len() {
            let remaining = target.wire.len() - pos;
            if remaining == self.wire.len() {
                return wire_eq_ignore_ascii_case(&target.wire[pos..], &self.wire);
            }
            if remaining < self.wire.len() {
                return false;
            }
            let label_len = usize::from(target.wire[pos]);
            if label_len == 0 {
                return false;
            }
            pos += 1 + label_len;
        }
        false
    }

    /// Return `true` when `self` lies within `zone` (`zone.zone_of(self)`).
    pub(crate) fn is_subdomain_of(&self, zone: &Self) -> bool {
        zone.zone_of(self)
    }

    /// Return `true` when `self` is a strict descendant of `zone`
    /// (`self.is_subdomain_of(zone) && self != zone`).
    pub(crate) fn is_strict_subdomain_of(&self, zone: &Self) -> bool {
        self.wire.len() > zone.wire.len() && zone.zone_of(self)
    }

    /// Return the immediate parent domain name by stripping the leftmost label,
    /// or `None` if `self` is the root domain `"."`.
    pub(crate) fn parent(&self) -> Option<Self> {
        let first_len = usize::from(*self.wire.first()?);
        if first_len == 0 {
            return None;
        }
        let rest = self.wire.get(1 + first_len..)?;
        Some(Self {
            wire: Box::from(rest),
        })
    }

    /// Return the canonical ASCII-lowercased suffix of `self` retaining the
    /// rightmost `keep_labels` non-root labels, with at most one allocation.
    pub(crate) fn suffix_lowercase(&self, keep_labels: usize) -> Option<Self> {
        let skip = self.label_count().checked_sub(keep_labels)?;
        let pos = advance_wire_labels(&self.wire, skip)?;
        Some(from_wire_slice_lowercased(&self.wire[pos..]))
    }

    /// Compute the canonical ASCII-lowercased longest common ancestor of
    /// `self` and `other` with a single allocation.
    pub(crate) fn longest_common_ancestor(&self, other: &Self) -> Self {
        let a_count = self.label_count();
        let b_count = other.label_count();
        let common = a_count.min(b_count);
        let mut a_pos =
            advance_wire_labels(&self.wire, a_count - common).unwrap_or(self.wire.len() - 1);
        let mut b_pos =
            advance_wire_labels(&other.wire, b_count - common).unwrap_or(other.wire.len() - 1);

        while a_pos + 1 < self.wire.len() && b_pos + 1 < other.wire.len() {
            if self.wire.len() - a_pos == other.wire.len() - b_pos
                && wire_eq_ignore_ascii_case(&self.wire[a_pos..], &other.wire[b_pos..])
            {
                break;
            }
            let a_len = usize::from(self.wire[a_pos]);
            let b_len = usize::from(other.wire[b_pos]);
            if a_len == 0 || b_len == 0 {
                break;
            }
            a_pos += 1 + a_len;
            b_pos += 1 + b_len;
        }
        from_wire_slice_lowercased(&self.wire[a_pos..])
    }

    /// Prepend a single raw non-empty DNS label to `self`, enforcing RFC 1035
    /// §2.3.4 label (`1..=63`) and total wire (`<= 255`) length limits.
    pub(crate) fn prepend_label(&self, label: &[u8]) -> Result<Self, DnsError> {
        if label.is_empty() {
            return Err(DnsError::Wire(DnsWireKind::EmptyLabel));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(DnsError::Wire(DnsWireKind::LabelTooLong {
                len: label.len(),
            }));
        }
        let total = 1usize
            .checked_add(label.len())
            .and_then(|n| n.checked_add(self.wire.len()))
            .ok_or(DnsError::Wire(DnsWireKind::NameTooLong {
                len: MAX_NAME_WIRE_LEN + 1,
            }))?;
        if total > MAX_NAME_WIRE_LEN {
            return Err(DnsError::Wire(DnsWireKind::NameTooLong { len: total }));
        }
        let mut wire = Vec::with_capacity(total);
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
        wire.extend_from_slice(&self.wire);
        Ok(Self {
            wire: wire.into_boxed_slice(),
        })
    }

    /// Perform RFC 6672 §3.2 `DNAME` target synthesis: if `self` is a strict
    /// subdomain of `dname_owner`, replace the trailing `dname_owner` suffix
    /// with `dname_target`.
    ///
    /// Returns:
    /// - `Ok(None)` if `self` is not a strict subdomain of `dname_owner`,
    /// - `Ok(Some(synthesized))` if synthesis succeeds within 255 wire octets,
    /// - `Err(DnsError::Wire(DnsWireKind::NameTooLong { .. }))` if the
    ///   synthesized name exceeds 255 wire octets (RFC 6672 §3.2 `YXDOMAIN`).
    pub(crate) fn synthesize_dname_target(
        &self,
        dname_owner: &Self,
        dname_target: &Self,
    ) -> Result<Option<Self>, DnsError> {
        if !self.is_strict_subdomain_of(dname_owner) {
            return Ok(None);
        }
        let prefix_len = self.wire.len() - dname_owner.wire.len();
        let total = prefix_len
            .checked_add(dname_target.wire.len())
            .ok_or(DnsError::Wire(DnsWireKind::NameTooLong {
                len: MAX_NAME_WIRE_LEN + 1,
            }))?;
        if total > MAX_NAME_WIRE_LEN {
            return Err(DnsError::Wire(DnsWireKind::NameTooLong { len: total }));
        }
        let mut wire = Vec::with_capacity(total);
        wire.extend_from_slice(&self.wire[..prefix_len]);
        wire.extend_from_slice(&dname_target.wire);
        Ok(Some(Self {
            wire: wire.into_boxed_slice(),
        }))
    }

    /// Format this domain name as an FQDN with trailing `.`, preserving ASCII
    /// case.
    pub(crate) fn to_fqdn(&self) -> String {
        self.to_string()
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.eq_ignore_ascii_case(other)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for label in self.labels() {
            state.write_u8(label.len() as u8);
            for &byte in label {
                state.write_u8(byte.to_ascii_lowercase());
            }
        }
        state.write_u8(0);
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            for &byte in label {
                match byte {
                    b'.' => f.write_str("\\.")?,
                    b'\\' => f.write_str("\\\\")?,
                    0x21..=0x7E => f.write_char(char::from(byte))?,
                    other => write!(f, "\\{other:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name(\"{self}\")")
    }
}

/// Iterator over non-root label octet slices of a [`Name`].
#[derive(Clone, Debug)]
pub(crate) struct Labels<'a> {
    wire: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let &len_byte = self.wire.get(self.pos)?;
        if len_byte == 0 {
            return None;
        }
        let len = usize::from(len_byte);
        let start = self.pos + 1;
        let end = start + len;
        let label = self.wire.get(start..end)?;
        self.pos = end;
        Some(label)
    }
}

fn push_wire_label(
    buf: &mut [u8; MAX_NAME_WIRE_LEN],
    current_len: usize,
    label: &[u8],
) -> Result<usize, DnsError> {
    //= references/rfc/rfc1035.txt#section-3.1
    //# The
    //# high order two bits of every length octet must be zero, and the
    //# remaining six bits of the length field limit the label to 63 octets or
    //# less.
    if label.len() > MAX_LABEL_LEN {
        return Err(DnsError::Wire(DnsWireKind::LabelTooLong {
            len: label.len(),
        }));
    }

    //= references/rfc/rfc1035.txt#section-3.1
    //# To simplify implementations, the total length of a domain name (i.e.,
    //# label octets and label length octets) is restricted to 255 octets or
    //# less.
    let needed_with_root = current_len
        .checked_add(1 + label.len() + 1)
        .ok_or(DnsError::Wire(DnsWireKind::NameTooLong {
            len: MAX_NAME_WIRE_LEN + 1,
        }))?;
    if needed_with_root > MAX_NAME_WIRE_LEN {
        return Err(DnsError::Wire(DnsWireKind::NameTooLong {
            len: needed_with_root,
        }));
    }

    buf[current_len] = label.len() as u8;
    let data_start = current_len + 1;
    let data_end = data_start + label.len();
    buf[data_start..data_end].copy_from_slice(label);
    Ok(data_end)
}

fn finalize_wire_name(buf: &mut [u8; MAX_NAME_WIRE_LEN], len: usize) -> Result<Name, DnsError> {
    if len >= MAX_NAME_WIRE_LEN {
        return Err(DnsError::Wire(DnsWireKind::NameTooLong { len: len + 1 }));
    }
    buf[len] = 0;
    let total = len + 1;
    Ok(Name {
        wire: Box::from(&buf[..total]),
    })
}

fn advance_wire_labels(wire: &[u8], count: usize) -> Option<usize> {
    let mut pos = 0usize;
    for _ in 0..count {
        let len = usize::from(*wire.get(pos)?);
        if len == 0 {
            return None;
        }
        pos = pos.checked_add(1 + len)?;
    }
    (pos < wire.len()).then_some(pos)
}

fn from_wire_slice_lowercased(wire: &[u8]) -> Name {
    let mut out = Vec::with_capacity(wire.len());
    append_wire_lowercased(wire, &mut out);
    Name {
        wire: out.into_boxed_slice(),
    }
}

fn append_wire_lowercased(wire: &[u8], out: &mut Vec<u8>) {
    let mut pos = 0usize;
    while pos < wire.len() {
        let label_len = usize::from(wire[pos]);
        out.push(wire[pos]);
        if label_len == 0 {
            break;
        }
        let start = pos + 1;
        let end = start + label_len;
        for &byte in &wire[start..end] {
            out.push(byte.to_ascii_lowercase());
        }
        pos = end;
    }
}

fn wire_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut pos = 0usize;
    while pos < a.len() {
        let len_a = usize::from(a[pos]);
        let len_b = usize::from(b[pos]);
        if len_a != len_b {
            return false;
        }
        if len_a == 0 {
            return pos + 1 == a.len();
        }
        let start = pos + 1;
        let end = start + len_a;
        if end > a.len() {
            return false;
        }
        if !a[start..end].eq_ignore_ascii_case(&b[start..end]) {
            return false;
        }
        pos = end;
    }
    false
}
