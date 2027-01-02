//! DNSSEC wire record types, RFC 4034 / RFC 5155 / RFC 6840 codecs, key tag
//! calculation, RFC 1982 serial arithmetic, and canonical RRset signing-input
//! construction.
//!
//! Pure Sans-IO, `#![forbid(unsafe_code)]`, and portable across all targets
//! including `wasm32-wasip2`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use super::header::{read_be_u16, read_be_u32};
use super::name::Name;
use super::record::{DnsClass, NsecRecord, Rdata, Record, RecordType};
use super::svcb::encode_svcb_rdata;
use crate::dns::{DnsError, DnsRdataLengthExpectation, DnsWireKind};

/// DNSKEY Zone Key flag bit (bit 7 in RFC 4034 §2.1.1 network bit order = `0x0100`).
pub const DNSKEY_FLAG_ZONE: u16 = 0x0100;

/// DNSKEY Secure Entry Point (SEP) flag bit (bit 15 in RFC 4034 §2.1.1 = `0x0001`).
pub const DNSKEY_FLAG_SEP: u16 = 0x0001;

/// DNSKEY REVOKE flag bit (bit 8 in RFC 5011 §2.1 = `0x0080`).
pub const DNSKEY_FLAG_REVOKE: u16 = 0x0080;

/// Mandatory DNSKEY Protocol field value (`3`, RFC 4034 §2.1.2).
pub const DNSKEY_PROTOCOL_DNSSEC: u8 = 3;

/// DNSSEC Algorithm 1 (RSA/MD5, deprecated — special key-tag calculation per
/// RFC 4034 Appendix B.1 and RFC 6840 §5.5).
pub const DNSSEC_ALG_RSAMD5: u8 = 1;

/// NSEC3 SHA-1 hash algorithm code (`1`, RFC 5155 §11).
pub const NSEC3_HASH_SHA1: u8 = 1;

/// NSEC3 Opt-Out flag bit (least significant bit of `Flags`, RFC 5155 §3.1.2.1).
pub const NSEC3_FLAG_OPT_OUT: u8 = 0x01;

const DNSKEY_HEADER_LEN: usize = 4;
const DS_HEADER_LEN: usize = 4;
const RRSIG_FIXED_HEADER_LEN: usize = 18;
const NSEC3_FIXED_HEADER_LEN: usize = 5;
const NSEC3PARAM_FIXED_HEADER_LEN: usize = 5;
const MAX_TYPE_BITMAP_OCTETS: usize = 32;
const MAX_RDATA_LEN: usize = u16::MAX as usize;
const MAX_NSEC3_LEN_FIELD: usize = u8::MAX as usize;
const RFC1982_HALF_SPACE: u32 = 0x8000_0000;

/// Policy controlling whether an empty Type Bit Maps field is permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeBitMapsPolicy {
    /// RFC 4034 §4.1.2 `NSEC`: at least one window block MUST be present.
    RequireNonEmpty,
    /// RFC 5155 §3.2.1 + RFC 6840 §6.4 `NSEC3`: empty non-terminals have zero
    /// Type Bit Map window blocks.
    AllowEmpty,
}

/// DNS Public Key (`DNSKEY`, `TYPE48`, RFC 4034 §2) record payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnskeyRecord {
    /// 16-bit Flags field (bit 7 = Zone Key `0x0100`, bit 8 = Revoke `0x0080`,
    /// bit 15 = SEP `0x0001`).
    pub flags: u16,
    /// 8-bit Protocol field (MUST be `3` for signature verification per
    /// RFC 4034 §2.1.2).
    pub protocol: u8,
    /// 8-bit DNSSEC cryptographic algorithm number (RFC 4034 §2.1.3).
    pub algorithm: u8,
    /// Raw algorithm-specific public key octets (RFC 4034 §2.1.4).
    pub public_key: Vec<u8>,
}

impl DnskeyRecord {
    /// Return `true` if the Zone Key flag (bit 7, `0x0100`) is set
    /// (RFC 4034 §2.1.1).
    pub const fn is_zone_key(&self) -> bool {
        (self.flags & DNSKEY_FLAG_ZONE) != 0
    }

    /// Return `true` if the Secure Entry Point (SEP) hint flag (bit 15,
    /// `0x0001`) is set (RFC 4034 §2.1.1).
    pub const fn is_sep(&self) -> bool {
        (self.flags & DNSKEY_FLAG_SEP) != 0
    }

    /// Return `true` if the RFC 5011 REVOKE flag (bit 8, `0x0080`) is set.
    pub const fn is_revoked(&self) -> bool {
        (self.flags & DNSKEY_FLAG_REVOKE) != 0
    }

    /// Return `true` if this DNSKEY carries Protocol `3` and the Zone Key flag
    /// (RFC 4034 §§2.1.1–2.1.2) and is not marked revoked (RFC 5011 §2.1).
    ///
    /// Covers normal RRset signature verification eligibility; RFC 5011
    /// self-signed trust-anchor revocation checks inspect [`Self::is_revoked`]
    /// separately.
    pub const fn is_valid_zone_signing_key(&self) -> bool {
        self.protocol == DNSKEY_PROTOCOL_DNSSEC && self.is_zone_key() && !self.is_revoked()
    }

    /// Compute the 16-bit DNSSEC Key Tag per RFC 4034 Appendix B and
    /// RFC 6840 §5.5 (Algorithm 1 erratum).
    pub fn key_tag(&self) -> u16 {
        //= references/rfc/rfc6840.txt#section-5.5
        //# Appendix B.1 of [RFC4034] incorrectly defines the Key Tag field
        //# calculation for algorithm 1.  It correctly says that the Key Tag is
        //# the most significant 16 of the least significant 24 bits of the
        //# public key modulus.  However, [RFC4034] then goes on to incorrectly
        //# say that this is fourth-to-last and third-to-last octets of the
        //# public key modulus.  It is, in fact, the third-to-last and second-to-
        //# last octets.
        if self.algorithm == DNSSEC_ALG_RSAMD5 {
            let len = self.public_key.len();
            if len < 3 {
                return 0;
            }
            return u16::from_be_bytes([self.public_key[len - 3], self.public_key[len - 2]]);
        }

        //= references/rfc/rfc4034.txt#appendix-B
        //# Please note that the algorithm for calculating the Key Tag is almost
        //# but not completely identical to the familiar ones-complement checksum
        //# used in many other Internet protocols.  Key Tags MUST be calculated
        //# using the algorithm described here rather than the ones complement
        //# checksum.
        let header = [
            (self.flags >> 8) as u8,
            self.flags as u8,
            self.protocol,
            self.algorithm,
        ];
        let mut ac: u32 = 0;
        for (i, byte) in header
            .into_iter()
            .chain(self.public_key.iter().copied())
            .enumerate()
        {
            ac = ac.wrapping_add(if (i & 1) != 0 {
                u32::from(byte)
            } else {
                u32::from(byte) << 8
            });
        }
        ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
        (ac & 0xFFFF) as u16
    }

    /// Build the exact DS digest input (`canonical_owner || DNSKEY_RDATA`) per
    /// RFC 4034 §5.1.4.
    pub fn ds_digest_input(&self, owner: &Name) -> Vec<u8> {
        //= references/rfc/rfc4034.txt#section-5.1.4
        //# The digest is calculated by concatenating the canonical form of the
        //# fully qualified owner name of the DNSKEY RR with the DNSKEY RDATA,
        //# and then applying the digest algorithm.
        let mut out =
            Vec::with_capacity(owner.as_wire().len() + DNSKEY_HEADER_LEN + self.public_key.len());
        owner.encode_lowercase_uncompressed(&mut out);
        write_dnskey_rdata_unchecked(self, &mut out);
        out
    }
}

/// Delegation Signer (`DS`, `TYPE43`, RFC 4034 §5) record payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DsRecord {
    /// Key Tag of the referenced child zone `DNSKEY` RR (RFC 4034 §5.1.1).
    pub key_tag: u16,
    /// Cryptographic algorithm number of the referenced `DNSKEY` RR
    /// (RFC 4034 §5.1.2).
    pub algorithm: u8,
    /// Digest algorithm identifier (for example `2` = SHA-256, `4` = SHA-384,
    /// RFC 4034 §5.1.3).
    pub digest_type: u8,
    /// Non-empty binary digest octets (RFC 4034 §5.1.4).
    pub digest: Vec<u8>,
}

/// Resource Record Signature (`RRSIG`, `TYPE46`, RFC 4034 §3) record payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrsigRecord {
    /// RR type of the covered RRset (RFC 4034 §3.1.1).
    pub type_covered: RecordType,
    /// Cryptographic signature algorithm number (RFC 4034 §3.1.2).
    pub algorithm: u8,
    /// Label count of the original owner name excluding root and wildcard
    /// (RFC 4034 §3.1.3).
    pub labels: u8,
    /// Original TTL of the covered RRset as signed in the authoritative zone
    /// (RFC 4034 §3.1.4).
    pub orig_ttl: u32,
    /// Signature Expiration timestamp in 32-bit RFC 1982 Unix seconds
    /// (RFC 4034 §3.1.5).
    pub expiration: u32,
    /// Signature Inception timestamp in 32-bit RFC 1982 Unix seconds
    /// (RFC 4034 §3.1.5).
    pub inception: u32,
    /// Key Tag of the verifying `DNSKEY` RR (RFC 4034 §3.1.6).
    pub key_tag: u16,
    /// Owner name of the signing zone's `DNSKEY` RR (wire case preserved;
    /// lowercased during canonicalization per RFC 6840 §5.1).
    pub signer_name: Name,
    /// Raw algorithm-specific cryptographic signature bytes (RFC 4034 §3.1.8).
    pub signature: Vec<u8>,
}

impl RrsigRecord {
    /// Return `true` if `now_unix_secs` falls within `[inception, expiration]`
    /// under RFC 1982 32-bit serial number arithmetic (RFC 4034 §3.1.5,
    /// RFC 4035 §5.3.1).
    ///
    /// Beyond the two RFC 4035 §5.3.1 `now` boundary checks, this also enforces
    /// `dnssec_serial_le(inception, expiration)` (matching BIND 9 and Unbound)
    /// so inverted `(inception > expiration)` windows on the far side of the
    /// 32-bit circle and signatures spanning `>= 2^31` seconds (~68 years) are
    /// rejected fail-closed.
    pub const fn is_valid_at(&self, now_unix_secs: u64) -> bool {
        //= references/rfc/rfc4034.txt#section-3.1.5
        //# The Signature Expiration and Inception fields specify a validity
        //# period for the signature.  The RRSIG record MUST NOT be used for
        //# authentication prior to the inception date and MUST NOT be used for
        //# authentication after the expiration date.
        //
        //= references/rfc/rfc4034.txt#section-3.1.5
        //# Because of this, all comparisons involving these fields MUST use
        //# "Serial number arithmetic", as defined in [RFC1982].
        let now = now_unix_secs as u32;
        dnssec_serial_le(self.inception, self.expiration)
            && dnssec_serial_le(self.inception, now)
            && dnssec_serial_le(now, self.expiration)
    }

    /// Return the remaining seconds until [`Self::expiration`] when
    /// [`Self::is_valid_at`] holds, or `None` if expired, not yet valid, or
    /// carrying an invalid interval (used for RFC 4035 §5.3.3 TTL capping).
    pub const fn remaining_validity_secs(&self, now_unix_secs: u64) -> Option<u32> {
        if !self.is_valid_at(now_unix_secs) {
            return None;
        }
        Some(self.expiration.wrapping_sub(now_unix_secs as u32))
    }

    /// Append the canonical RRSIG RDATA prefix (18-byte header + lowercased
    /// uncompressed `signer_name`, excluding `signature`) to `out` per
    /// RFC 4034 §3.1.8.1 and RFC 6840 §5.1.
    pub fn encode_signed_data_prefix(&self, out: &mut Vec<u8>) {
        write_rrsig_fixed_header(self, out);
        self.signer_name.encode_lowercase_uncompressed(out);
    }
}

/// Next Secure version 3 (`NSEC3`, `TYPE50`, RFC 5155 §3) record payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Record {
    /// Cryptographic hash algorithm (`1` = SHA-1, RFC 5155 §3.1.1).
    pub hash_algorithm: u8,
    /// 8-bit Flags field (LSB `0x01` = Opt-Out, RFC 5155 §3.1.2).
    pub flags: u8,
    /// Number of additional hash iterations (RFC 5155 §3.1.3).
    pub iterations: u16,
    /// Binary salt octets (`0..=255` bytes, RFC 5155 §§3.1.4–3.1.5).
    pub salt: Vec<u8>,
    /// Binary next hashed owner name (`1..=255` bytes, RFC 5155 §§3.1.6–3.1.7).
    pub next_hashed_owner_name: Vec<u8>,
    /// Ordered `(window_block, bitmap)` pairs; MAY be empty for empty
    /// non-terminals (RFC 5155 §3.2.1, RFC 6840 §6.4).
    pub type_bit_maps: Vec<(u8, Vec<u8>)>,
}

impl Nsec3Record {
    /// Return `true` if the Opt-Out flag (`0x01`) is set (RFC 5155 §3.1.2.1).
    pub const fn is_opt_out(&self) -> bool {
        (self.flags & NSEC3_FLAG_OPT_OUT) != 0
    }

    /// Return `true` if any undefined NSEC3 flag bit (bits `0..=6`, mask
    /// `0xFE`) is set (RFC 5155 §3.1.2).
    pub const fn has_unknown_flags(&self) -> bool {
        (self.flags & !NSEC3_FLAG_OPT_OUT) != 0
    }

    /// Return `true` if `rtype`'s bit is set in this NSEC3 record's Type Bit
    /// Maps (RFC 5155 §3.2.1).
    pub fn contains_type(&self, rtype: RecordType) -> bool {
        type_bit_maps_contains(&self.type_bit_maps, rtype)
    }

    /// Return `true` if at least one non-pseudo RR type bit is set in any
    /// window block (RFC 5155 §3.2.1).
    pub fn has_any_non_pseudo_type(&self) -> bool {
        type_bit_maps_has_non_pseudo(&self.type_bit_maps)
    }
}

/// NSEC3 Parameters (`NSEC3PARAM`, `TYPE51`, RFC 5155 §4) record payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3ParamRecord {
    /// Cryptographic hash algorithm (`1` = SHA-1, RFC 5155 §4.1.1).
    pub hash_algorithm: u8,
    /// 8-bit Flags field (validators ignore records with non-zero flags per
    /// RFC 5155 §4.1.2).
    pub flags: u8,
    /// Number of additional hash iterations (RFC 5155 §4.1.3).
    pub iterations: u16,
    /// Binary salt octets (`0..=255` bytes, RFC 5155 §§4.1.4–4.1.5).
    pub salt: Vec<u8>,
}

/// Compare two 32-bit DNSSEC timestamps (`a <= b`) using RFC 1982 serial
/// number arithmetic (`SERIAL_BITS = 32`).
///
/// Returns `false` at the undefined `2^31` antipode so callers fail closed.
pub const fn dnssec_serial_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < RFC1982_HALF_SPACE
}

/// Decompose an RR type code into `(window_block, byte_index, bit_mask)` in
/// RFC 4034 §4.1.2 network bit order.
const fn type_bit_coords(rtype: RecordType) -> (u8, usize, u8) {
    let code = rtype.to_u16();
    let window = (code >> 8) as u8;
    let low = (code & 0xFF) as u8;
    let byte_idx = (low / 8) as usize;
    let bit_mask = 0x80u8 >> (low % 8);
    (window, byte_idx, bit_mask)
}

/// Construct canonical `(window_block, bitmap)` pairs for `types` with strictly
/// increasing window blocks and no trailing zero octets (RFC 4034 §4.1.2,
/// RFC 5155 §3.2.1).
pub fn build_type_bit_maps(types: &[RecordType]) -> Vec<(u8, Vec<u8>)> {
    let mut windows: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for &rtype in types {
        let (window, byte_idx, bit_mask) = type_bit_coords(rtype);
        let bitmap = windows.entry(window).or_default();
        if bitmap.len() <= byte_idx {
            bitmap.resize(byte_idx + 1, 0);
        }
        bitmap[byte_idx] |= bit_mask;
    }
    windows.into_iter().collect()
}

/// Decode NSEC / NSEC3 Type Bit Maps from `bytes`, enforcing RFC 4034 §4.1.2,
/// RFC 5155 §3.2.1, and RFC 6840 §6.4 window-order, bitmap-length (`1..=32`),
/// and no-trailing-zero invariants.
pub fn decode_type_bit_maps(
    bytes: &[u8],
    rtype: RecordType,
    policy: TypeBitMapsPolicy,
) -> Result<Vec<(u8, Vec<u8>)>, DnsError> {
    if bytes.is_empty() {
        return match policy {
            TypeBitMapsPolicy::RequireNonEmpty => {
                Err(DnsError::Wire(DnsWireKind::NsecEmptyTypeBitMaps))
            }
            //= references/rfc/rfc6840.txt#section-6.4
            //# An NSEC3 record that matches an Empty Non-Terminal effectively has no
            //# type associated with it.  This NSEC3 record has an empty type bit
            //# map.
            TypeBitMapsPolicy::AllowEmpty => Ok(Vec::new()),
        };
    }

    //= references/rfc/rfc4034.txt#section-4.1.2
    //# Blocks are present in the NSEC RR RDATA in increasing numerical
    //# order.
    //
    //= references/rfc/rfc4034.txt#section-4.1.2
    //# Blocks with no types present MUST NOT be included.  Trailing zero
    //# octets in the bitmap MUST be omitted.
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    let mut prev_window: Option<u8> = None;

    while pos < bytes.len() {
        let remaining = bytes.len() - pos;
        if remaining < 2 {
            return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: rtype.to_u16(),
                expected: DnsRdataLengthExpectation::TypeBitMapHeader,
                actual: remaining,
            }));
        }
        let window = bytes[pos];
        let len = usize::from(bytes[pos + 1]);
        if let Some(previous) = prev_window
            && window <= previous
        {
            return Err(DnsError::Wire(DnsWireKind::NsecWindowsNotAscending {
                previous,
                current: window,
            }));
        }
        if len == 0 || len > MAX_TYPE_BITMAP_OCTETS {
            return Err(DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock {
                window,
                len,
            }));
        }

        let bitmap_start = pos + 2;
        let available = bytes.len() - bitmap_start;
        if len > available {
            return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: rtype.to_u16(),
                expected: DnsRdataLengthExpectation::TypeBitMapPayload {
                    window,
                    expected: len,
                },
                actual: available,
            }));
        }
        let bitmap_end = bitmap_start + len;
        let bitmap = &bytes[bitmap_start..bitmap_end];
        if bitmap.last() == Some(&0) {
            return Err(DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock {
                window,
                len,
            }));
        }

        blocks.push((window, bitmap.to_vec()));
        prev_window = Some(window);
        pos = bitmap_end;
    }

    Ok(blocks)
}

/// Validate canonical NSEC / NSEC3 Type Bit Maps prior to wire encoding and
/// return their exact encoded byte length.
pub fn validate_type_bit_maps(
    blocks: &[(u8, Vec<u8>)],
    policy: TypeBitMapsPolicy,
) -> Result<usize, DnsError> {
    if blocks.is_empty() {
        return match policy {
            TypeBitMapsPolicy::RequireNonEmpty => {
                Err(DnsError::Wire(DnsWireKind::NsecEmptyTypeBitMaps))
            }
            TypeBitMapsPolicy::AllowEmpty => Ok(0),
        };
    }

    let mut prev_window: Option<u8> = None;
    let mut wire_len = 0usize;
    for (window, bitmap) in blocks {
        if let Some(previous) = prev_window
            && *window <= previous
        {
            return Err(DnsError::Wire(DnsWireKind::NsecWindowsNotAscending {
                previous,
                current: *window,
            }));
        }
        if bitmap.is_empty() || bitmap.len() > MAX_TYPE_BITMAP_OCTETS || bitmap.last() == Some(&0) {
            return Err(DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock {
                window: *window,
                len: bitmap.len(),
            }));
        }
        prev_window = Some(*window);
        wire_len = wire_len.saturating_add(2).saturating_add(bitmap.len());
    }
    ensure_rdata_len(wire_len)?;
    Ok(wire_len)
}

/// Append pre-validated Type Bit Map blocks to `out`.
pub fn write_type_bit_maps(blocks: &[(u8, Vec<u8>)], out: &mut Vec<u8>) {
    for (window, bitmap) in blocks {
        out.push(*window);
        out.push(bitmap.len() as u8);
        out.extend_from_slice(bitmap);
    }
}

/// Return `true` if `code` is a DNS pseudo-type, Meta-TYPE, QTYPE, or reserved
/// RR type code that cannot exist in zone data (`TYPE0`, `OPT=41`, `128..=255`,
/// `65535`; RFC 4034 §4.1.2, RFC 5155 §3.2.1, RFC 6895 §3.1).
pub const fn is_pseudo_or_reserved_rtype(code: u16) -> bool {
    matches!(code, 0 | 41 | 128..=255 | 65535)
}

/// Return `true` if `code` is a reserved or meta/QCLASS DNS class code that
/// cannot appear in authoritative zone RRsets (`0`, `128..=255` including
/// `NONE=254` and `ANY=255`, `57344..=65279`, `65535`; RFC 6895 §3.2).
pub const fn is_reserved_or_meta_class(code: u16) -> bool {
    matches!(code, 0 | 128..=255 | 57_344..=65_279 | 65_535)
}

/// Return `true` if `(class, rtype)` is decoded into a typed [`Rdata`] variant
/// by the wire codec (so an opaque `Rdata::Unknown` carrying this type must
/// not be treated as valid canonical RDATA).
pub(super) const fn is_known_typed_rtype(class: DnsClass, rtype: RecordType) -> bool {
    match rtype {
        RecordType::Ns
        | RecordType::Cname
        | RecordType::Soa
        | RecordType::Ptr
        | RecordType::Dname
        | RecordType::Ds
        | RecordType::Rrsig
        | RecordType::Nsec
        | RecordType::Dnskey
        | RecordType::Nsec3
        | RecordType::Nsec3Param => true,
        RecordType::A | RecordType::Aaaa | RecordType::Svcb | RecordType::Https => {
            matches!(class, DnsClass::In)
        }
        RecordType::Txt
        | RecordType::Srv
        | RecordType::Opt
        | RecordType::Any
        | RecordType::Unknown(_) => false,
    }
}

/// Return `true` if `rtype` is one of the 17 legacy RFC 4034 §6.2 item 3 /
/// RFC 3597 §7 RR types containing embedded domain names that require
/// downcasing during canonicalization and do not yet have a typed wire decoder
/// (`MD`, `MF`, `MB`, `MG`, `MR`, `MINFO`, `MX`, `RP`, `AFSDB`, `RT`, `SIG`,
/// `PX`, `NXT`, `SRV`, `NAPTR`, `KX`, `A6`).
pub(super) const fn is_untyped_rfc4034_canonical_rtype(rtype: RecordType) -> bool {
    matches!(
        rtype.to_u16(),
        3 | 4 | 7 | 8 | 9 | 14 | 15 | 17 | 18 | 21 | 24 | 26 | 30 | 33 | 35 | 36 | 38
    )
}

/// Return `true` if `rtype`'s bit is set in `blocks`, ignoring pseudo-types
/// and reserved QTYPE/Meta-TYPE codes on read per RFC 4034 §4.1.2 and
/// RFC 5155 §3.2.1.
pub fn type_bit_maps_contains(blocks: &[(u8, Vec<u8>)], rtype: RecordType) -> bool {
    if is_pseudo_or_reserved_rtype(rtype.to_u16()) {
        return false;
    }
    let (target_window, byte_idx, bit_mask) = type_bit_coords(rtype);
    blocks
        .iter()
        .find(|(window, _)| *window == target_window)
        .and_then(|(_, bitmap)| bitmap.get(byte_idx))
        .is_some_and(|&byte| (byte & bit_mask) != 0)
}

/// Return `true` if at least one non-pseudo RR type bit is set in any window
/// block, ignoring RFC 4034 §4.1.2 / RFC 5155 §3.2.1 / RFC 6895 §3.1
/// pseudo-types and reserved QTYPE/Meta-TYPE ranges (`TYPE0`, `OPT=41`,
/// `128..=255`, and `65535`).
pub fn type_bit_maps_has_non_pseudo(blocks: &[(u8, Vec<u8>)]) -> bool {
    for &(window, ref bitmap) in blocks {
        for (byte_idx, &byte) in bitmap.iter().take(MAX_TYPE_BITMAP_OCTETS).enumerate() {
            if byte == 0 {
                continue;
            }
            if window != 0 && window != 255 {
                return true;
            }
            for bit in 0..8u8 {
                if (byte & (0x80u8 >> bit)) == 0 {
                    continue;
                }
                let code = (u16::from(window) << 8) | ((byte_idx as u16) * 8 + u16::from(bit));
                if !is_pseudo_or_reserved_rtype(code) {
                    return true;
                }
            }
        }
    }
    false
}

fn ensure_rdata_len(len: usize) -> Result<(), DnsError> {
    if len > MAX_RDATA_LEN {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len,
            max: MAX_RDATA_LEN,
        }));
    }
    Ok(())
}

/// Decode `DNSKEY` (`TYPE48`) RDATA from `slice` (RFC 4034 §2.1).
pub fn decode_dnskey_rdata(slice: &[u8]) -> Result<DnskeyRecord, DnsError> {
    ensure_rdata_len(slice.len())?;
    if slice.len() < DNSKEY_HEADER_LEN {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Dnskey.to_u16(),
            expected: DnsRdataLengthExpectation::DnskeyHeader,
            actual: slice.len(),
        }));
    }
    let flags = u16::from_be_bytes([slice[0], slice[1]]);
    let protocol = slice[2];
    let algorithm = slice[3];
    let public_key = slice[DNSKEY_HEADER_LEN..].to_vec();
    Ok(DnskeyRecord {
        flags,
        protocol,
        algorithm,
        public_key,
    })
}

fn write_dnskey_rdata_unchecked(record: &DnskeyRecord, out: &mut Vec<u8>) {
    out.extend_from_slice(&record.flags.to_be_bytes());
    out.push(record.protocol);
    out.push(record.algorithm);
    out.extend_from_slice(&record.public_key);
}

fn write_rrsig_fixed_header(record: &RrsigRecord, out: &mut Vec<u8>) {
    out.extend_from_slice(&record.type_covered.to_u16().to_be_bytes());
    out.push(record.algorithm);
    out.push(record.labels);
    out.extend_from_slice(&record.orig_ttl.to_be_bytes());
    out.extend_from_slice(&record.expiration.to_be_bytes());
    out.extend_from_slice(&record.inception.to_be_bytes());
    out.extend_from_slice(&record.key_tag.to_be_bytes());
}

fn ensure_rrsig_rdata_len(record: &RrsigRecord) -> Result<(), DnsError> {
    let total_len = RRSIG_FIXED_HEADER_LEN
        .saturating_add(record.signer_name.as_wire().len())
        .saturating_add(record.signature.len());
    ensure_rdata_len(total_len)
}

/// Validate and encode `DNSKEY` (`TYPE48`) RDATA to `out` (RFC 4034 §2.1).
pub fn encode_dnskey_rdata(record: &DnskeyRecord, out: &mut Vec<u8>) -> Result<(), DnsError> {
    ensure_rdata_len(DNSKEY_HEADER_LEN.saturating_add(record.public_key.len()))?;
    write_dnskey_rdata_unchecked(record, out);
    Ok(())
}

/// Decode `DS` (`TYPE43`) RDATA from `slice` (RFC 4034 §5.1).
pub fn decode_ds_rdata(slice: &[u8]) -> Result<DsRecord, DnsError> {
    ensure_rdata_len(slice.len())?;
    if slice.len() <= DS_HEADER_LEN {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Ds.to_u16(),
            expected: DnsRdataLengthExpectation::DsRecord,
            actual: slice.len(),
        }));
    }
    let key_tag = u16::from_be_bytes([slice[0], slice[1]]);
    let algorithm = slice[2];
    let digest_type = slice[3];
    let digest = slice[DS_HEADER_LEN..].to_vec();
    Ok(DsRecord {
        key_tag,
        algorithm,
        digest_type,
        digest,
    })
}

/// Validate and encode `DS` (`TYPE43`) RDATA to `out` (RFC 4034 §5.1).
pub fn encode_ds_rdata(record: &DsRecord, out: &mut Vec<u8>) -> Result<(), DnsError> {
    if record.digest.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Ds.to_u16(),
            expected: DnsRdataLengthExpectation::DsRecord,
            actual: DS_HEADER_LEN,
        }));
    }
    ensure_rdata_len(DS_HEADER_LEN.saturating_add(record.digest.len()))?;
    out.extend_from_slice(&record.key_tag.to_be_bytes());
    out.push(record.algorithm);
    out.push(record.digest_type);
    out.extend_from_slice(&record.digest);
    Ok(())
}

/// Decode `RRSIG` (`TYPE46`) RDATA from `packet[rdata_start..rdata_end]`,
/// rejecting compression pointers in `Signer's Name` per RFC 4034 §3.1.7 and
/// RFC 3597 §4.
pub fn decode_rrsig_rdata(
    packet: &[u8],
    rdata_start: usize,
    rdata_end: usize,
) -> Result<RrsigRecord, DnsError> {
    let slice = packet
        .get(rdata_start..rdata_end)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    ensure_rdata_len(slice.len())?;
    // Need 18-byte fixed header + at least 1-byte root Signer's Name (`0x00`).
    if slice.len() < RRSIG_FIXED_HEADER_LEN + 1 {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Rrsig.to_u16(),
            expected: DnsRdataLengthExpectation::RrsigHeader,
            actual: slice.len(),
        }));
    }

    let type_covered = RecordType::from_u16(read_be_u16(slice, 0)?);
    let algorithm = slice[2];
    let labels = slice[3];
    let orig_ttl = read_be_u32(slice, 4)?;
    let expiration = read_be_u32(slice, 8)?;
    let inception = read_be_u32(slice, 12)?;
    let key_tag = read_be_u16(slice, 16)?;

    let (signer_name, sig_start) =
        Name::decode_wire_uncompressed(packet, rdata_start + RRSIG_FIXED_HEADER_LEN, rdata_end)
            .map_err(|err| match err {
                DnsError::Wire(DnsWireKind::UnexpectedEof) => {
                    DnsError::Wire(DnsWireKind::InvalidRdataLength {
                        rtype: RecordType::Rrsig.to_u16(),
                        expected: DnsRdataLengthExpectation::RrsigHeader,
                        actual: slice.len(),
                    })
                }
                other => other,
            })?;
    let signature = packet[sig_start..rdata_end].to_vec();

    Ok(RrsigRecord {
        type_covered,
        algorithm,
        labels,
        orig_ttl,
        expiration,
        inception,
        key_tag,
        signer_name,
        signature,
    })
}

/// Validate and encode `RRSIG` (`TYPE46`) RDATA to `out`, preserving original
/// ASCII case on the uncompressed `Signer's Name` (RFC 4034 §3.1.7).
pub fn encode_rrsig_rdata(record: &RrsigRecord, out: &mut Vec<u8>) -> Result<(), DnsError> {
    ensure_rrsig_rdata_len(record)?;
    //= references/rfc/rfc4034.txt#section-3.1.7
    //# A sender MUST NOT use DNS name compression on the Signer's Name field
    //# when transmitting a RRSIG RR.
    write_rrsig_fixed_header(record, out);
    record.signer_name.encode_uncompressed(out);
    out.extend_from_slice(&record.signature);
    Ok(())
}

/// Decode unicast `NSEC` (`TYPE47`) RDATA from `packet[rdata_start..rdata_end]`,
/// rejecting compression pointers in `Next Domain Name` (RFC 4034 §4.1.1) and
/// requiring non-empty canonical Type Bit Maps (RFC 4034 §4.1.2).
pub fn decode_nsec_rdata_unicast(
    packet: &[u8],
    rdata_start: usize,
    rdata_end: usize,
) -> Result<NsecRecord, DnsError> {
    let slice = packet
        .get(rdata_start..rdata_end)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    ensure_rdata_len(slice.len())?;

    let (next_domain_name, after_name) =
        Name::decode_wire_uncompressed(packet, rdata_start, rdata_end).map_err(
            |err| match err {
                DnsError::Wire(DnsWireKind::UnexpectedEof) => {
                    DnsError::Wire(DnsWireKind::InvalidRdataLength {
                        rtype: RecordType::Nsec.to_u16(),
                        expected: DnsRdataLengthExpectation::NsecNextDomainName,
                        actual: slice.len(),
                    })
                }
                other => other,
            },
        )?;
    let type_bit_maps = decode_type_bit_maps(
        &packet[after_name..rdata_end],
        RecordType::Nsec,
        TypeBitMapsPolicy::RequireNonEmpty,
    )?;

    Ok(NsecRecord {
        next_domain_name,
        type_bit_maps,
    })
}

/// Validate and encode `NSEC` (`TYPE47`) RDATA to `out` in uncompressed form,
/// preserving exact wire case on `Next Domain Name` (RFC 4034 §4.1,
/// RFC 6840 §5.1).
pub fn encode_nsec_rdata_uncompressed(
    record: &NsecRecord,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    let bitmaps_len =
        validate_type_bit_maps(&record.type_bit_maps, TypeBitMapsPolicy::RequireNonEmpty)?;
    ensure_rdata_len(
        record
            .next_domain_name
            .as_wire()
            .len()
            .saturating_add(bitmaps_len),
    )?;

    //= references/rfc/rfc4034.txt#section-4.1.1
    //# A sender MUST NOT use DNS name compression on the Next Domain Name
    //# field when transmitting an NSEC RR.
    record.next_domain_name.encode_uncompressed(out);
    write_type_bit_maps(&record.type_bit_maps, out);
    Ok(())
}

/// Decode `NSEC3` (`TYPE50`) RDATA from `slice` (RFC 5155 §3.2, RFC 6840 §6.4).
pub fn decode_nsec3_rdata(slice: &[u8]) -> Result<Nsec3Record, DnsError> {
    ensure_rdata_len(slice.len())?;
    if slice.len() < NSEC3_FIXED_HEADER_LEN {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Nsec3.to_u16(),
            expected: DnsRdataLengthExpectation::Nsec3Header,
            actual: slice.len(),
        }));
    }

    let hash_algorithm = slice[0];
    let flags = slice[1];
    let iterations = u16::from_be_bytes([slice[2], slice[3]]);
    let salt_len = usize::from(slice[4]);

    let after_header = &slice[NSEC3_FIXED_HEADER_LEN..];
    // Must contain `salt_len` salt octets plus the 1-octet `Hash Length` field.
    if after_header.len() < salt_len + 1 {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Nsec3.to_u16(),
            expected: DnsRdataLengthExpectation::Nsec3Salt { expected: salt_len },
            actual: after_header.len(),
        }));
    }
    let salt = after_header[..salt_len].to_vec();

    //= references/rfc/rfc5155.txt#section-3.1.6
    //# The Hash Length field defines the length of the Next Hashed Owner
    //# Name field, ranging in value from 1 to 255 octets.
    let hash_len = usize::from(after_header[salt_len]);
    if hash_len == 0 {
        return Err(DnsError::Wire(DnsWireKind::Nsec3InvalidHashLength {
            len: 0,
        }));
    }

    let after_hash_len = &after_header[salt_len + 1..];
    if after_hash_len.len() < hash_len {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Nsec3.to_u16(),
            expected: DnsRdataLengthExpectation::Nsec3NextHashedOwnerName { expected: hash_len },
            actual: after_hash_len.len(),
        }));
    }
    let next_hashed_owner_name = after_hash_len[..hash_len].to_vec();
    let type_bit_maps = decode_type_bit_maps(
        &after_hash_len[hash_len..],
        RecordType::Nsec3,
        TypeBitMapsPolicy::AllowEmpty,
    )?;

    Ok(Nsec3Record {
        hash_algorithm,
        flags,
        iterations,
        salt,
        next_hashed_owner_name,
        type_bit_maps,
    })
}

/// Validate and encode `NSEC3` (`TYPE50`) RDATA to `out` (RFC 5155 §3.2,
/// RFC 6840 §6.4).
pub fn encode_nsec3_rdata(record: &Nsec3Record, out: &mut Vec<u8>) -> Result<(), DnsError> {
    if record.salt.len() > MAX_NSEC3_LEN_FIELD {
        return Err(DnsError::Wire(DnsWireKind::Nsec3SaltTooLong {
            len: record.salt.len(),
        }));
    }
    if record.next_hashed_owner_name.is_empty()
        || record.next_hashed_owner_name.len() > MAX_NSEC3_LEN_FIELD
    {
        return Err(DnsError::Wire(DnsWireKind::Nsec3InvalidHashLength {
            len: record.next_hashed_owner_name.len(),
        }));
    }
    let bitmaps_len = validate_type_bit_maps(&record.type_bit_maps, TypeBitMapsPolicy::AllowEmpty)?;
    let total_len = (NSEC3_FIXED_HEADER_LEN + 1)
        .saturating_add(record.salt.len())
        .saturating_add(record.next_hashed_owner_name.len())
        .saturating_add(bitmaps_len);
    ensure_rdata_len(total_len)?;

    out.push(record.hash_algorithm);
    out.push(record.flags);
    out.extend_from_slice(&record.iterations.to_be_bytes());
    out.push(record.salt.len() as u8);
    out.extend_from_slice(&record.salt);
    out.push(record.next_hashed_owner_name.len() as u8);
    out.extend_from_slice(&record.next_hashed_owner_name);
    write_type_bit_maps(&record.type_bit_maps, out);
    Ok(())
}

/// Decode `NSEC3PARAM` (`TYPE51`) RDATA from `slice` (RFC 5155 §4.2).
pub fn decode_nsec3param_rdata(slice: &[u8]) -> Result<Nsec3ParamRecord, DnsError> {
    ensure_rdata_len(slice.len())?;
    if slice.len() < NSEC3PARAM_FIXED_HEADER_LEN {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Nsec3Param.to_u16(),
            expected: DnsRdataLengthExpectation::Nsec3ParamHeader,
            actual: slice.len(),
        }));
    }

    let hash_algorithm = slice[0];
    let flags = slice[1];
    let iterations = u16::from_be_bytes([slice[2], slice[3]]);
    let salt_len = usize::from(slice[4]);
    let remaining = &slice[NSEC3PARAM_FIXED_HEADER_LEN..];
    if remaining.len() != salt_len {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Nsec3Param.to_u16(),
            expected: DnsRdataLengthExpectation::Nsec3ParamSalt { expected: salt_len },
            actual: remaining.len(),
        }));
    }

    Ok(Nsec3ParamRecord {
        hash_algorithm,
        flags,
        iterations,
        salt: remaining.to_vec(),
    })
}

/// Validate and encode `NSEC3PARAM` (`TYPE51`) RDATA to `out` (RFC 5155 §4.2).
pub fn encode_nsec3param_rdata(
    record: &Nsec3ParamRecord,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    if record.salt.len() > MAX_NSEC3_LEN_FIELD {
        return Err(DnsError::Wire(DnsWireKind::Nsec3SaltTooLong {
            len: record.salt.len(),
        }));
    }
    out.push(record.hash_algorithm);
    out.push(record.flags);
    out.extend_from_slice(&record.iterations.to_be_bytes());
    out.push(record.salt.len() as u8);
    out.extend_from_slice(&record.salt);
    Ok(())
}

/// Encode `rdata` (for record class `class`) in RFC 4034 §6.2 + RFC 6840 §5.1
/// canonical wire form into `out` without partial writes on error.
///
/// Embedded domain names are uncompressed and ASCII-lowercased for `NS`,
/// `CNAME`, `SOA`, `PTR`, `DNAME`, and `RRSIG`, whereas `NSEC` (`Next Domain
/// Name`, RFC 6840 §5.1) and `SVCB`/`HTTPS` (`TargetName`, RFC 3597 §7 /
/// RFC 9460 §2.2) preserve exact wire case.
///
/// Fails closed if:
/// - an `IN`-only typed variant is paired with a non-`IN` class;
/// - a known typed RR (such as a malformed resilient-mode DNSSEC RR) is passed
///   as opaque [`Rdata::Unknown`] ([`DnsWireKind::OpaqueKnownRdata`]); or
/// - an untyped legacy RFC 4034 §6.2 type with embedded domain names (`MX`,
///   `SRV`, `NAPTR`, etc.) is passed as [`Rdata::Unknown`]
///   ([`DnsWireKind::UnsupportedCanonicalRdata`]).
pub fn encode_canonical_rdata(
    class: DnsClass,
    rdata: &Rdata,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    if rdata.requires_in_class() && class != DnsClass::In {
        return Err(DnsError::Wire(DnsWireKind::InvalidClassForRdata {
            rtype: rdata.rtype().to_u16(),
            class: class.to_u16(),
        }));
    }

    //= references/rfc/rfc4034.txt#section-6.2
    //# 1.  every domain name in the RR is fully expanded (no DNS name
    //#     compression) and fully qualified;
    //
    //= references/rfc/rfc4034.txt#section-6.2
    //# 3.  if the type of the RR is NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR,
    //#     HINFO, MINFO, MX, HINFO, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX,
    //#     SRV, DNAME, A6, RRSIG, or NSEC, all uppercase US-ASCII letters in
    //#     the DNS names contained within the RDATA are replaced by the
    //#     corresponding lowercase US-ASCII letters;
    //
    //= references/rfc/rfc6840.txt#section-5.1
    //# When canonicalizing DNS names (for both ordering and signing), DNS
    //# names in the RDATA section of NSEC resource records are not converted
    //# to lowercase.  DNS names in the RDATA section of RRSIG resource
    //# records are converted to lowercase.
    match rdata {
        Rdata::A(addr) => {
            out.extend_from_slice(&addr.octets());
            Ok(())
        }
        Rdata::Aaaa(addr) => {
            out.extend_from_slice(&addr.octets());
            Ok(())
        }
        Rdata::Ns(name) | Rdata::Cname(name) | Rdata::Ptr(name) | Rdata::Dname(name) => {
            name.encode_lowercase_uncompressed(out);
            Ok(())
        }
        Rdata::Soa(soa) => {
            soa.mname.encode_lowercase_uncompressed(out);
            soa.rname.encode_lowercase_uncompressed(out);
            out.extend_from_slice(&soa.serial.to_be_bytes());
            out.extend_from_slice(&soa.refresh.to_be_bytes());
            out.extend_from_slice(&soa.retry.to_be_bytes());
            out.extend_from_slice(&soa.expire.to_be_bytes());
            out.extend_from_slice(&soa.minimum.to_be_bytes());
            Ok(())
        }
        Rdata::Dnskey(dnskey) => encode_dnskey_rdata(dnskey, out),
        Rdata::Ds(ds) => encode_ds_rdata(ds, out),
        Rdata::Rrsig(rrsig) => {
            ensure_rrsig_rdata_len(rrsig)?;
            // RFC 6840 §5.1: RRSIG signer_name IS lowercased in canonical form.
            rrsig.encode_signed_data_prefix(out);
            out.extend_from_slice(&rrsig.signature);
            Ok(())
        }
        Rdata::Nsec(nsec) => {
            // RFC 6840 §5.1: NSEC Next Domain Name is NOT lowercased in
            // canonical form.
            encode_nsec_rdata_uncompressed(nsec, out)
        }
        Rdata::Nsec3(nsec3) => encode_nsec3_rdata(nsec3, out),
        Rdata::Nsec3Param(param) => encode_nsec3param_rdata(param, out),
        Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
            // RFC 3597 §7 & RFC 9460 §2.2: TargetName preserves case.
            encode_svcb_rdata(svcb, out)
        }
        Rdata::MalformedSvcb { rtype, data } => {
            if !matches!(rtype, RecordType::Svcb | RecordType::Https) {
                return Err(DnsError::Wire(DnsWireKind::UnsupportedCanonicalRdata {
                    rtype: rtype.to_u16(),
                }));
            }
            // RFC 3597 §7 & RFC 9460 §2.2: SVCB (64) and HTTPS (65) are
            // post-RFC 3597 RR types with uncompressed, case-preserved RDATA,
            // so their DNSSEC canonical form is their exact wire RDATA bytes
            // even when semantic SVCB validation failed under resilient
            // decoding. Preserving raw wire bytes lets validly signed malformed
            // SVCB/HTTPS RRsets authenticate as `Secure` and fall back to
            // `A`/`AAAA` per RFC 9460 §2.2 instead of failing closed as `Bogus`.
            ensure_rdata_len(data.len())?;
            out.extend_from_slice(data);
            Ok(())
        }
        Rdata::Unknown { rtype, data } => {
            if is_known_typed_rtype(class, *rtype) {
                return Err(DnsError::Wire(DnsWireKind::OpaqueKnownRdata {
                    rtype: rtype.to_u16(),
                }));
            }
            if is_untyped_rfc4034_canonical_rtype(*rtype) {
                // Remaining RFC 1035 / RFC 3597 legacy RR types with embedded
                // names (`MX`, `SRV`, `NAPTR`, `MD`, `MF`, `MB`, `MG`, `MR`,
                // `MINFO`, `RP`, `AFSDB`, `RT`, `SIG`, `PX`, `NXT`, `KX`, `A6`)
                // fail closed until typed decoders are added.
                //= references/rfc/rfc4034.txt#section-6.2
                //= type=todo
                //# 1.  every domain name in the RR is fully expanded (no DNS name
                //#     compression) and fully qualified;
                //
                //= references/rfc/rfc4034.txt#section-6.2
                //= type=todo
                //# 3.  if the type of the RR is NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR,
                //#     HINFO, MINFO, MX, HINFO, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX,
                //#     SRV, DNAME, A6, RRSIG, or NSEC, all uppercase US-ASCII letters in
                //#     the DNS names contained within the RDATA are replaced by the
                //#     corresponding lowercase US-ASCII letters;
                return Err(DnsError::Wire(DnsWireKind::UnsupportedCanonicalRdata {
                    rtype: rtype.to_u16(),
                }));
            }
            ensure_rdata_len(data.len())?;
            out.extend_from_slice(data);
            Ok(())
        }
    }
}

/// Reconstruct the exact cryptographic signing input
/// `RRSIG_RDATA_without_sig || RR(1) || RR(2) ...` per RFC 4034 §§3.1.8.1,
/// 6.2, 6.3, RFC 4035 §§5.3.1–5.3.2, and RFC 6840 §5.1.
///
/// Validates non-empty RRset, signable `type_covered` and `class`,
/// owner/class/type match for every RR, and
/// `rrsig.labels <= owner.dnssec_label_count()`, then sorts canonical RDATA
/// octets in ascending unsigned lexicographical order and deduplicates
/// identical canonical RRs per RFC 4034 §6.3.
pub fn encode_rrsig_signed_data(
    owner: &Name,
    class: DnsClass,
    rrsig: &RrsigRecord,
    rrset: &[&Record],
) -> Result<Vec<u8>, DnsError> {
    if rrset.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::RrsigSignedDataEmptyRrset));
    }
    let covered_code = rrsig.type_covered.to_u16();
    if rrsig.type_covered == RecordType::Rrsig || is_pseudo_or_reserved_rtype(covered_code) {
        return Err(DnsError::Wire(DnsWireKind::RrsigInvalidTypeCovered {
            rtype: covered_code,
        }));
    }
    let class_code = class.to_u16();
    if is_reserved_or_meta_class(class_code) {
        return Err(DnsError::Wire(DnsWireKind::RrsigInvalidClass {
            class: class_code,
        }));
    }

    let canonical_owner =
        owner
            .canonical_owner_for_rrsig_labels(rrsig.labels)
            .ok_or(DnsError::Wire(DnsWireKind::RrsigLabelsExceedOwner {
                labels: rrsig.labels,
                owner_labels: owner.dnssec_label_count(),
            }))?;

    let mut canonical_rdatas: Vec<Vec<u8>> = Vec::with_capacity(rrset.len());
    for &rr in rrset {
        if rr.name != *owner {
            return Err(DnsError::Wire(DnsWireKind::RrsigRrsetOwnerMismatch));
        }
        if rr.class != class {
            return Err(DnsError::Wire(DnsWireKind::RrsigRrsetClassMismatch {
                expected: class_code,
                actual: rr.class.to_u16(),
            }));
        }
        if rr.rtype() != rrsig.type_covered {
            return Err(DnsError::Wire(DnsWireKind::RrsigRrsetTypeMismatch {
                expected: covered_code,
                actual: rr.rtype().to_u16(),
            }));
        }

        let mut rdata_buf = Vec::new();
        encode_canonical_rdata(rr.class, &rr.rdata, &mut rdata_buf)?;
        ensure_rdata_len(rdata_buf.len())?;
        canonical_rdatas.push(rdata_buf);
    }

    //= references/rfc/rfc4034.txt#section-6.3
    //# For the purposes of DNS security, RRs with the same owner name,
    //# class, and type are sorted by treating the RDATA portion of the
    //# canonical form of each RR as a left-justified unsigned octet sequence
    //# in which the absence of an octet sorts before a zero octet.
    //
    //= references/rfc/rfc4034.txt#section-6.3
    //# If the implementation chooses to handle this protocol error
    //# in the spirit of the robustness principle (being liberal in what it
    //# accepts), it MUST remove all but one of the duplicate RR(s) for the
    //# purposes of calculating the canonical form of the RRset.
    canonical_rdatas.sort();
    canonical_rdatas.dedup();

    let total_rdata_bytes: usize = canonical_rdatas
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    let per_rr_overhead = canonical_owner.as_wire().len().saturating_add(10);
    let estimated = RRSIG_FIXED_HEADER_LEN
        .saturating_add(rrsig.signer_name.as_wire().len())
        .saturating_add(canonical_rdatas.len().saturating_mul(per_rr_overhead))
        .saturating_add(total_rdata_bytes);
    let mut out = Vec::with_capacity(estimated);

    //= references/rfc/rfc4034.txt#section-3.1.8.1
    //# A signature covers the RRSIG RDATA (excluding the Signature Field)
    //# and covers the data RRset specified by the RRSIG owner name, RRSIG
    //# class, and RRSIG Type Covered fields.
    rrsig.encode_signed_data_prefix(&mut out);

    let type_bytes = covered_code.to_be_bytes();
    let class_bytes = class_code.to_be_bytes();
    let ttl_bytes = rrsig.orig_ttl.to_be_bytes();
    for rdata in &canonical_rdatas {
        canonical_owner.encode_uncompressed(&mut out);
        out.extend_from_slice(&type_bytes);
        out.extend_from_slice(&class_bytes);
        out.extend_from_slice(&ttl_bytes);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    Ok(out)
}
