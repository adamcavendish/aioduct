//! RFC 9460 SVCB/HTTPS, RFC 9461 `dohpath`, and RFC 9848 `ech` RDATA wire
//! codec.
//!
//! Pure Sans-IO, `#![forbid(unsafe_code)]`, and portable across all targets
//! including `wasm32-wasip2`.

#![forbid(unsafe_code)]

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::name::Name;
use super::record::RecordType;
use crate::dns::{DnsError, DnsRdataLengthExpectation, DnsWireKind};

/// Reserved `SvcParamKey` code point `"Invalid key"` (RFC 9460 §14.3.2).
pub(crate) const INVALID_SVC_PARAM_KEY: u16 = 65_535;

/// Start of the IANA Private Use `SvcParamKey` range (RFC 9460 §14.3.2).
const PRIVATE_USE_KEY_START: u16 = 65_280;

/// Validated SVCB / HTTPS `SvcParamKey` code point (`0..=65534`; never
/// `65535`, RFC 9460 §14.3.2).
///
/// Orders strictly by numeric wire value so ascending key invariants match
/// `Ord` directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SvcParamKey(u16);

impl SvcParamKey {
    /// Key `0`: `mandatory` (RFC 9460 §8).
    pub(crate) const MANDATORY: Self = Self(0);
    /// Key `1`: `alpn` (RFC 9460 §7.1).
    pub(crate) const ALPN: Self = Self(1);
    /// Key `2`: `no-default-alpn` (RFC 9460 §7.1).
    pub(crate) const NO_DEFAULT_ALPN: Self = Self(2);
    /// Key `3`: `port` (RFC 9460 §7.2).
    pub(crate) const PORT: Self = Self(3);
    /// Key `4`: `ipv4hint` (RFC 9460 §7.3).
    pub(crate) const IPV4HINT: Self = Self(4);
    /// Key `5`: `ech` (RFC 9848 §3).
    //= references/rfc/rfc9848.txt#section-9
    //# | 5      | ech  | TLS Encrypted      | IETF       | RFC 9848  |
    //# |        |      | ClientHello Config |            |           |
    pub(crate) const ECH: Self = Self(5);
    /// Key `6`: `ipv6hint` (RFC 9460 §7.3).
    pub(crate) const IPV6HINT: Self = Self(6);
    /// Key `7`: `dohpath` (RFC 9461 §5).
    //= references/rfc/rfc9461.txt#section-9
    //# |  7   |dohpath| DNS-over-HTTPS |RFC 9461 | IETF       | RFC 9461  |
    //# |      |       | path template  |         |            |           |
    pub(crate) const DOHPATH: Self = Self(7);

    /// Construct a validated `SvcParamKey`, rejecting reserved `"Invalid key"`
    /// `65535` (RFC 9460 §14.3.2).
    pub(crate) const fn from_u16(raw: u16) -> Result<Self, DnsError> {
        //= references/rfc/rfc9460.txt#section-14.3.2
        //# |   65535   | N/A             | Reserved       |RFC 9460 |IETF      |
        //# |           |                 | ("Invalid      |         |          |
        //# |           |                 | key")          |         |          |
        if raw == INVALID_SVC_PARAM_KEY {
            return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamKey {
                key: raw,
            }));
        }
        Ok(Self(raw))
    }

    /// Return the 16-bit wire numeric value of this key.
    pub(crate) const fn to_u16(self) -> u16 {
        self.0
    }

    /// Return `true` if this key has a typed representation in [`SvcParam`].
    pub(crate) const fn is_known(self) -> bool {
        self.0 <= Self::DOHPATH.0
    }

    /// Return `true` if this key lies in the IANA Private Use range
    /// `65280..=65534` (RFC 9460 §14.3.2).
    pub(crate) const fn is_private_use(self) -> bool {
        // `SvcParamKey` never holds `INVALID_SVC_PARAM_KEY` (65535).
        self.0 >= PRIVATE_USE_KEY_START
    }
}

impl fmt::Display for SvcParamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MANDATORY => f.write_str("mandatory"),
            Self::ALPN => f.write_str("alpn"),
            Self::NO_DEFAULT_ALPN => f.write_str("no-default-alpn"),
            Self::PORT => f.write_str("port"),
            Self::IPV4HINT => f.write_str("ipv4hint"),
            Self::ECH => f.write_str("ech"),
            Self::IPV6HINT => f.write_str("ipv6hint"),
            Self::DOHPATH => f.write_str("dohpath"),
            Self(other) => write!(f, "key{other}"),
        }
    }
}

/// Parsed SVCB / HTTPS service parameter (`SvcParamKey=SvcParamValue`,
/// RFC 9460 §§2.2, 7, 8, RFC 9461 §5, RFC 9848 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SvcParam {
    /// Key `0` (`mandatory`): strictly ascending non-empty list of mandatory
    /// keys (never contains `0` or `65535`).
    Mandatory(Vec<SvcParamKey>),
    /// Key `1` (`alpn`): non-empty sequence of non-empty ALPN protocol IDs
    /// (`1..=255` octets each).
    Alpn(Vec<Vec<u8>>),
    /// Key `2` (`no-default-alpn`): empty marker forbidding default ALPN use.
    NoDefaultAlpn,
    /// Key `3` (`port`): alternative endpoint TCP or UDP port (`0..=65535`).
    Port(u16),
    /// Key `4` (`ipv4hint`): non-empty list of IPv4 address hints.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// Key `5` (`ech`): outer-framed `ECHConfigList` wire bytes including its
    /// redundant 2-octet length prefix (RFC 9848 §3).
    Ech(Vec<u8>),
    /// Key `6` (`ipv6hint`): non-empty list of IPv6 address hints.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// Key `7` (`dohpath`): validated relative UTF-8 URI Template containing
    /// the `dns` variable (RFC 9461 §5).
    DohPath(String),
    /// Unrecognized or private-use parameter (`8..=65534`) preserving raw wire
    /// value bytes (RFC 9460 §§2.2, 2.4.3, 4.3).
    Unknown { key: SvcParamKey, value: Vec<u8> },
}

impl SvcParam {
    /// Return the wire [`SvcParamKey`] for this parameter.
    pub(crate) const fn key(&self) -> SvcParamKey {
        match self {
            Self::Mandatory(_) => SvcParamKey::MANDATORY,
            Self::Alpn(_) => SvcParamKey::ALPN,
            Self::NoDefaultAlpn => SvcParamKey::NO_DEFAULT_ALPN,
            Self::Port(_) => SvcParamKey::PORT,
            Self::Ipv4Hint(_) => SvcParamKey::IPV4HINT,
            Self::Ech(_) => SvcParamKey::ECH,
            Self::Ipv6Hint(_) => SvcParamKey::IPV6HINT,
            Self::DohPath(_) => SvcParamKey::DOHPATH,
            Self::Unknown { key, .. } => *key,
        }
    }

    /// Compute the exact encoded wire byte length of this parameter's value,
    /// ensuring it fits within the 16-bit `SvcParamValue` length field.
    fn encoded_value_len(&self) -> Result<u16, DnsError> {
        let raw_len = match self {
            Self::Mandatory(keys) => keys.len().saturating_mul(2),
            Self::Alpn(ids) => ids.iter().fold(0usize, |acc, id| {
                acc.saturating_add(1).saturating_add(id.len())
            }),
            Self::NoDefaultAlpn => 0,
            Self::Port(_) => 2,
            Self::Ipv4Hint(addrs) => addrs.len().saturating_mul(4),
            Self::Ech(bytes) => bytes.len(),
            Self::Ipv6Hint(addrs) => addrs.len().saturating_mul(16),
            Self::DohPath(template) => template.len(),
            Self::Unknown { value, .. } => value.len(),
        };
        u16::try_from(raw_len).map_err(|_| {
            DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: raw_len,
                max: usize::from(u16::MAX),
            })
        })
    }
}

/// Parsed SVCB (`TYPE64`) or HTTPS (`TYPE65`) resource record payload
/// (RFC 9460 §§2.2, 2.4, 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SvcbRecord {
    /// Relative priority (`0` = AliasMode, `1..=65535` = ServiceMode;
    /// smaller values are preferred, RFC 9460 §2.4.1).
    pub(crate) priority: u16,
    /// Uncompressed target domain name (`.`, alias target, or alternative
    /// endpoint host, RFC 9460 §§2.2, 2.5).
    pub(crate) target_name: Name,
    /// Wire-ordered `SvcParams` in strictly increasing [`SvcParamKey`] order.
    ///
    /// Per RFC 9460 §2.4.2, recipients MUST ignore any `SvcParams` on
    /// AliasMode records (`priority == 0`). Prefer [`Self::service_params`]
    /// and the typed getters when interpreting a record semantically.
    pub(crate) params: Vec<SvcParam>,
}

impl SvcbRecord {
    /// Construct an AliasMode record (`priority = 0`) with no parameters.
    pub(crate) const fn alias(target_name: Name) -> Self {
        Self {
            priority: 0,
            target_name,
            params: Vec::new(),
        }
    }

    /// Return `true` when this record is in AliasMode (`SvcPriority == 0`,
    /// RFC 9460 §2.4.1).
    pub(crate) const fn is_alias_mode(&self) -> bool {
        //= references/rfc/rfc9460.txt#section-2.4.1
        //# When SvcPriority is 0, the SVCB record is in AliasMode
        //# (Section 2.4.2).  Otherwise, it is in ServiceMode (Section 2.4.3).
        self.priority == 0
    }

    /// Return `true` when this record is in ServiceMode (`SvcPriority >= 1`,
    /// RFC 9460 §2.4.1).
    pub(crate) const fn is_service_mode(&self) -> bool {
        self.priority != 0
    }

    /// Resolve the effective target domain name per RFC 9460 §2.5:
    ///
    /// - In **ServiceMode**: returns `Some(owner)` when `target_name` is `"."`,
    ///   otherwise `Some(&self.target_name)`.
    /// - In **AliasMode**: returns `None` when `target_name` is `"."`
    ///   (advisory service-unavailable indicator, RFC 9460 §2.5.1), otherwise
    ///   `Some(&self.target_name)`.
    pub(crate) fn effective_target<'a>(&'a self, owner: &'a Name) -> Option<&'a Name> {
        if self.target_name.is_root() {
            if self.is_service_mode() {
                //= references/rfc/rfc9460.txt#section-2.5.2
                //# For ServiceMode SVCB RRs, if TargetName has the value ".", then the
                //# owner name of this record MUST be used as the effective TargetName.
                Some(owner)
            } else {
                None
            }
        } else {
            Some(&self.target_name)
        }
    }

    /// Return the semantically active `SvcParams` for this record.
    ///
    /// In AliasMode (`priority == 0`), returns an empty slice because
    /// RFC 9460 §2.4.2 requires recipients to ignore any `SvcParams` present.
    pub(crate) fn service_params(&self) -> &[SvcParam] {
        //= references/rfc/rfc9460.txt#section-2.4.2
        //# In AliasMode, recipients MUST ignore any SvcParams that are present.
        if self.is_alias_mode() {
            &[]
        } else {
            &self.params
        }
    }

    /// Look up a semantically active parameter by key (always `None` in
    /// AliasMode).
    pub(crate) fn param(&self, key: SvcParamKey) -> Option<&SvcParam> {
        self.service_params()
            .iter()
            .find(|param| param.key() == key)
    }

    /// Return the `mandatory` key list, if active in ServiceMode.
    pub(crate) fn mandatory(&self) -> Option<&[SvcParamKey]> {
        match self.param(SvcParamKey::MANDATORY) {
            Some(SvcParam::Mandatory(keys)) => Some(keys.as_slice()),
            _ => None,
        }
    }

    /// Return the `alpn` protocol IDs, if active in ServiceMode.
    pub(crate) fn alpn(&self) -> Option<&[Vec<u8>]> {
        match self.param(SvcParamKey::ALPN) {
            Some(SvcParam::Alpn(ids)) => Some(ids.as_slice()),
            _ => None,
        }
    }

    /// Return `true` if `no-default-alpn` is active in ServiceMode.
    pub(crate) fn no_default_alpn(&self) -> bool {
        matches!(
            self.param(SvcParamKey::NO_DEFAULT_ALPN),
            Some(SvcParam::NoDefaultAlpn)
        )
    }

    /// Return the `port` value, if active in ServiceMode.
    pub(crate) fn port(&self) -> Option<u16> {
        match self.param(SvcParamKey::PORT) {
            Some(SvcParam::Port(port)) => Some(*port),
            _ => None,
        }
    }

    /// Return the `ipv4hint` addresses, if active in ServiceMode.
    pub(crate) fn ipv4_hints(&self) -> Option<&[Ipv4Addr]> {
        match self.param(SvcParamKey::IPV4HINT) {
            Some(SvcParam::Ipv4Hint(addrs)) => Some(addrs.as_slice()),
            _ => None,
        }
    }

    /// Return the raw `ECHConfigList` bytes from `ech`, if active in
    /// ServiceMode.
    pub(crate) fn ech(&self) -> Option<&[u8]> {
        match self.param(SvcParamKey::ECH) {
            Some(SvcParam::Ech(bytes)) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Return the `ipv6hint` addresses, if active in ServiceMode.
    pub(crate) fn ipv6_hints(&self) -> Option<&[Ipv6Addr]> {
        match self.param(SvcParamKey::IPV6HINT) {
            Some(SvcParam::Ipv6Hint(addrs)) => Some(addrs.as_slice()),
            _ => None,
        }
    }

    /// Return the `dohpath` URI Template, if active in ServiceMode.
    pub(crate) fn dohpath(&self) -> Option<&str> {
        match self.param(SvcParamKey::DOHPATH) {
            Some(SvcParam::DohPath(template)) => Some(template.as_str()),
            _ => None,
        }
    }

    /// Return `true` when this ServiceMode record's explicit `mandatory` keys
    /// and any present protocol-mapping `automatically_mandatory` keys are all
    /// contained in `supported_keys` (RFC 9460 §8).
    ///
    /// Protocol-level value checks (such as ALPN transport intersection) are
    /// performed separately by client resolution layers. Always returns `false`
    /// for AliasMode records.
    pub(crate) fn supports_mandatory_keys(
        &self,
        supported_keys: &[SvcParamKey],
        automatically_mandatory: &[SvcParamKey],
    ) -> bool {
        if self.is_alias_mode() {
            return false;
        }
        //= references/rfc/rfc9460.txt#section-8
        //# The SvcParamKey "mandatory" is used to indicate
        //# any mandatory keys for this RR, in addition to any automatically
        //# mandatory keys that are present.
        if let Some(mandatory_keys) = self.mandatory()
            && !mandatory_keys
                .iter()
                .all(|key| supported_keys.contains(key))
        {
            return false;
        }
        self.params.iter().all(|param| {
            let key = param.key();
            !automatically_mandatory.contains(&key) || supported_keys.contains(&key)
        })
    }
}

/// Decode SVCB (`TYPE64`) or HTTPS (`TYPE65`) RDATA from `packet[rdata_start..rdata_end]`
/// per RFC 9460 §§2.2, 2.4.2, 2.4.3, 6, 7, 8, RFC 9461 §5, and RFC 9848 §3.
pub(crate) fn decode_svcb_rdata(
    packet: &[u8],
    rtype: RecordType,
    rdata_start: usize,
    rdata_end: usize,
) -> Result<SvcbRecord, DnsError> {
    let slice = packet
        .get(rdata_start..rdata_end)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    if slice.len() > usize::from(u16::MAX) {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: slice.len(),
            max: usize::from(u16::MAX),
        }));
    }
    if slice.len() < 3 {
        // Need at least 2-octet SvcPriority + 1-octet root TargetName (`0x00`).
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: rtype.to_u16(),
            expected: DnsRdataLengthExpectation::SvcbHeader,
            actual: slice.len(),
        }));
    }

    let priority = u16::from_be_bytes([slice[0], slice[1]]);
    let (target_name, mut cursor) =
        Name::decode_wire_uncompressed(packet, rdata_start + 2, rdata_end).map_err(
            |err| match err {
                DnsError::Wire(DnsWireKind::UnexpectedEof) => {
                    DnsError::Wire(DnsWireKind::InvalidRdataLength {
                        rtype: rtype.to_u16(),
                        expected: DnsRdataLengthExpectation::SvcbHeader,
                        actual: slice.len(),
                    })
                }
                other => other,
            },
        )?;

    let mut params = Vec::new();
    let mut prev_key: Option<u16> = None;

    while cursor < rdata_end {
        let remaining = rdata_end - cursor;
        //= references/rfc/rfc9460.txt#section-2.2
        //# Clients MUST consider an RR malformed if:
        //#
        //# *  the end of the RDATA occurs within a SvcParam.
        //#
        //# *  SvcParamKeys are not in strictly increasing numeric order.
        //#
        //# *  the SvcParamValue for a SvcParamKey does not have the expected
        //#    format.
        if remaining < 4 {
            return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: rtype.to_u16(),
                expected: DnsRdataLengthExpectation::SvcbParamHeader,
                actual: remaining,
            }));
        }

        let raw_key = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
        let value_len = usize::from(u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]));
        let value_start = cursor + 4;
        let available = rdata_end - value_start;
        if value_len > available {
            return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: rtype.to_u16(),
                expected: DnsRdataLengthExpectation::SvcbParamValue {
                    key: raw_key,
                    expected: value_len,
                },
                actual: available,
            }));
        }
        let value_end = value_start + value_len;

        if let Some(previous) = prev_key
            && raw_key <= previous
        {
            return Err(DnsError::Wire(DnsWireKind::SvcbParamKeysNotAscending {
                previous,
                current: raw_key,
            }));
        }
        prev_key = Some(raw_key);

        let key = SvcParamKey::from_u16(raw_key)?;
        let param = decode_svc_param(key, &packet[value_start..value_end])?;
        params.push(param);
        cursor = value_end;
    }

    let record = SvcbRecord {
        priority,
        target_name,
        params,
    };
    validate_service_mode_consistency(&record)?;
    Ok(record)
}

/// Validate and encode SVCB (`TYPE64`) or HTTPS (`TYPE65`) RDATA to `out`,
/// emitting an uncompressed, case-preserved `TargetName` and canonical
/// wire-format `SvcParams` (RFC 9460 §2.2, RFC 3597 §§3–4).
///
/// Validates all parameters and value lengths before mutating `out`.
pub(crate) fn encode_svcb_rdata(record: &SvcbRecord, out: &mut Vec<u8>) -> Result<(), DnsError> {
    validate_record_params(record)?;
    validate_service_mode_consistency(record)?;

    out.extend_from_slice(&record.priority.to_be_bytes());
    //= references/rfc/rfc9460.txt#section-2.2
    //# *  the uncompressed, fully qualified TargetName, represented as a
    //#    sequence of length-prefixed labels per Section 3.1 of [RFC1035].
    //
    //= references/rfc/rfc3597.txt#section-3
    //# In particular, the character case of domain names that
    //# are not subject to compression MUST be preserved.
    record.target_name.encode_uncompressed(out);

    for param in &record.params {
        encode_svc_param(param, out);
    }

    Ok(())
}

fn validate_record_params(record: &SvcbRecord) -> Result<(), DnsError> {
    let mut total_rdata_len = 2usize.saturating_add(record.target_name.as_wire().len());
    let mut prev_key: Option<u16> = None;
    for param in &record.params {
        let key = param.key();
        let raw_key = key.to_u16();
        //= references/rfc/rfc9460.txt#section-2.2
        //# SvcParamKeys SHALL appear in increasing numeric order.
        if let Some(previous) = prev_key
            && raw_key <= previous
        {
            return Err(DnsError::Wire(DnsWireKind::SvcbParamKeysNotAscending {
                previous,
                current: raw_key,
            }));
        }
        prev_key = Some(raw_key);

        match param {
            SvcParam::Mandatory(keys) => validate_mandatory_keys(keys)?,
            SvcParam::Alpn(ids) => validate_alpn_ids(ids)?,
            SvcParam::NoDefaultAlpn | SvcParam::Port(_) => {}
            SvcParam::Ipv4Hint(addrs) => {
                if addrs.is_empty() {
                    return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                        key: SvcParamKey::IPV4HINT.to_u16(),
                    }));
                }
            }
            SvcParam::Ech(bytes) => validate_ech_config_list(bytes)?,
            SvcParam::Ipv6Hint(addrs) => {
                if addrs.is_empty() {
                    return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                        key: SvcParamKey::IPV6HINT.to_u16(),
                    }));
                }
            }
            SvcParam::DohPath(template) => validate_dohpath(template)?,
            SvcParam::Unknown { key, .. } => {
                if key.is_known() {
                    return Err(DnsError::Wire(DnsWireKind::SvcbKnownKeyAsUnknown {
                        key: key.to_u16(),
                    }));
                }
            }
        }
        let val_len = usize::from(param.encoded_value_len()?);
        total_rdata_len = total_rdata_len.saturating_add(4).saturating_add(val_len);
    }
    if total_rdata_len > usize::from(u16::MAX) {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: total_rdata_len,
            max: usize::from(u16::MAX),
        }));
    }
    Ok(())
}

fn validate_service_mode_consistency(record: &SvcbRecord) -> Result<(), DnsError> {
    if record.is_alias_mode() {
        return Ok(());
    }

    let has_alpn = record
        .params
        .binary_search_by_key(&SvcParamKey::ALPN, SvcParam::key)
        .is_ok();
    let has_no_default_alpn = record
        .params
        .binary_search_by_key(&SvcParamKey::NO_DEFAULT_ALPN, SvcParam::key)
        .is_ok();

    //= references/rfc/rfc9460.txt#section-2.4.3
    //# Clients MUST reject any RR
    //# whose recognized SvcParams are not self-consistent and MAY reject the
    //# entire RRset.
    //
    //= references/rfc/rfc9460.txt#section-7.1.1
    //# When "no-default-alpn" is specified in an RR, "alpn" must
    //# also be specified in order for the RR to be "self-consistent"
    //# (Section 2.4.3).
    if has_no_default_alpn && !has_alpn {
        return Err(DnsError::Wire(DnsWireKind::SvcbNoDefaultAlpnWithoutAlpn));
    }

    if let Some(SvcParam::Mandatory(required_keys)) = record.params.first() {
        //= references/rfc/rfc9460.txt#section-8
        //# For self-consistency
        //# (Section 2.4.3), listed keys MUST also appear in the SvcParams.
        for &required in required_keys {
            if record
                .params
                .binary_search_by_key(&required, SvcParam::key)
                .is_err()
            {
                return Err(DnsError::Wire(DnsWireKind::SvcbMissingMandatoryParam {
                    key: required.to_u16(),
                }));
            }
        }
    }

    Ok(())
}

fn decode_svc_param(key: SvcParamKey, value: &[u8]) -> Result<SvcParam, DnsError> {
    match key {
        SvcParamKey::MANDATORY => decode_mandatory(value),
        SvcParamKey::ALPN => decode_alpn(value),
        SvcParamKey::NO_DEFAULT_ALPN => {
            //= references/rfc/rfc9460.txt#section-7.1.1
            //# For "no-default-alpn", the presentation and wire-format values MUST
            //# be empty.
            if !value.is_empty() {
                return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                    key: SvcParamKey::NO_DEFAULT_ALPN.to_u16(),
                }));
            }
            Ok(SvcParam::NoDefaultAlpn)
        }
        SvcParamKey::PORT => {
            //= references/rfc/rfc9460.txt#section-7.2
            //# The wire format of the SvcParamValue is the corresponding 2-octet
            //# numeric value in network byte order.
            let octets: [u8; 2] = value.try_into().map_err(|_| {
                DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                    key: SvcParamKey::PORT.to_u16(),
                })
            })?;
            Ok(SvcParam::Port(u16::from_be_bytes(octets)))
        }
        SvcParamKey::IPV4HINT => decode_ipv4hint(value),
        SvcParamKey::ECH => {
            validate_ech_config_list(value)?;
            Ok(SvcParam::Ech(value.to_vec()))
        }
        SvcParamKey::IPV6HINT => decode_ipv6hint(value),
        SvcParamKey::DOHPATH => {
            //= references/rfc/rfc9461.txt#section-5
            //# "dohpath" is a single-valued SvcParamKey whose value (in both
            //# presentation format and wire format) MUST be a URI Template in
            //# relative form ([RFC6570], Section 1.1) encoded in UTF-8 [RFC3629].
            let template = std::str::from_utf8(value).map_err(|_| {
                DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                    key: SvcParamKey::DOHPATH.to_u16(),
                })
            })?;
            validate_dohpath(template)?;
            Ok(SvcParam::DohPath(template.to_owned()))
        }
        other => {
            //= references/rfc/rfc9460.txt#section-2.4.3
            //# Unless specified otherwise by the protocol mapping, clients
            //# MUST ignore any SvcParam that they do not recognize.
            Ok(SvcParam::Unknown {
                key: other,
                value: value.to_vec(),
            })
        }
    }
}

fn decode_mandatory(value: &[u8]) -> Result<SvcParam, DnsError> {
    let invalid = || {
        DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::MANDATORY.to_u16(),
        })
    };
    let (chunks, remainder) = value.as_chunks::<2>();
    if chunks.is_empty() || !remainder.is_empty() {
        return Err(invalid());
    }

    let mut keys = Vec::with_capacity(chunks.len());
    let mut prev: Option<u16> = None;

    //= references/rfc/rfc9460.txt#section-8
    //# In wire format, the keys are represented by their numeric values in
    //# network byte order, concatenated in strictly increasing numeric
    //# order.
    //#
    //# This SvcParamKey is always automatically mandatory and MUST NOT
    //# appear in its own value-list.
    for &chunk in chunks {
        let raw = u16::from_be_bytes(chunk);
        let key = SvcParamKey::from_u16(raw).map_err(|_| invalid())?;
        if key == SvcParamKey::MANDATORY || prev.is_some_and(|p| raw <= p) {
            return Err(invalid());
        }
        prev = Some(raw);
        keys.push(key);
    }

    Ok(SvcParam::Mandatory(keys))
}

fn validate_mandatory_keys(keys: &[SvcParamKey]) -> Result<(), DnsError> {
    if keys.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::MANDATORY.to_u16(),
        }));
    }
    let mut prev: Option<u16> = None;
    for &key in keys {
        let raw = key.to_u16();
        if key == SvcParamKey::MANDATORY || prev.is_some_and(|p| raw <= p) {
            return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: SvcParamKey::MANDATORY.to_u16(),
            }));
        }
        prev = Some(raw);
    }
    Ok(())
}

fn decode_alpn(value: &[u8]) -> Result<SvcParam, DnsError> {
    //= references/rfc/rfc9460.txt#section-7.1.1
    //# The wire-format value for "alpn" consists of at least one alpn-id
    //# prefixed by its length as a single octet, and these length-value
    //# pairs are concatenated to form the SvcParamValue.  These pairs MUST
    //# exactly fill the SvcParamValue; otherwise, the SvcParamValue is
    //# malformed.
    if value.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::ALPN.to_u16(),
        }));
    }

    let mut ids = Vec::new();
    let mut pos = 0usize;
    while pos < value.len() {
        let id_len = usize::from(value[pos]);
        let start = pos + 1;
        if id_len == 0 || id_len > value.len() - start {
            return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: SvcParamKey::ALPN.to_u16(),
            }));
        }
        let end = start + id_len;
        ids.push(value[start..end].to_vec());
        pos = end;
    }

    Ok(SvcParam::Alpn(ids))
}

fn validate_alpn_ids(ids: &[Vec<u8>]) -> Result<(), DnsError> {
    if ids.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::ALPN.to_u16(),
        }));
    }
    for id in ids {
        if id.is_empty() || id.len() > usize::from(u8::MAX) {
            return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: SvcParamKey::ALPN.to_u16(),
            }));
        }
    }
    Ok(())
}

fn decode_ipv4hint(value: &[u8]) -> Result<SvcParam, DnsError> {
    //= references/rfc/rfc9460.txt#section-7.3
    //# The wire format for each parameter is a sequence of IP addresses in
    //# network byte order (for the respective address family).
    //
    //= references/rfc/rfc9460.txt#section-7.3
    //# An empty
    //# list of addresses is invalid.
    let (chunks, remainder) = value.as_chunks::<4>();
    if chunks.is_empty() || !remainder.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::IPV4HINT.to_u16(),
        }));
    }
    let addrs = chunks.iter().copied().map(Ipv4Addr::from).collect();
    Ok(SvcParam::Ipv4Hint(addrs))
}

fn decode_ipv6hint(value: &[u8]) -> Result<SvcParam, DnsError> {
    let (chunks, remainder) = value.as_chunks::<16>();
    if chunks.is_empty() || !remainder.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::IPV6HINT.to_u16(),
        }));
    }
    let addrs = chunks.iter().copied().map(Ipv6Addr::from).collect();
    Ok(SvcParam::Ipv6Hint(addrs))
}

/// Validate outer `ECHConfigList` TLV framing (RFC 9848 §3, RFC 9849 §4):
/// `uint16 list_len` (`>= 4`, matching `value.len() - 2`) followed by one or
/// more `ECHConfig` entries (`uint16 version`, `uint16 length`, `opaque[length]`)
/// filling the list exactly.
///
/// Inner version-specific `ECHConfigContents` crypto parsing is intentionally
/// left to the TLS layer so DNS wire decoding remains decoupled from TLS ECH
/// version/HPKE support (RFC 9460 §4.3, RFC 9849 §4).
fn validate_ech_config_list(value: &[u8]) -> Result<(), DnsError> {
    let invalid = || {
        DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::ECH.to_u16(),
        })
    };

    //= references/rfc/rfc9848.txt#section-3
    //# In wire format, the value of the parameter is an ECHConfigList
    //# (Section 4 of [ECH]), including the redundant length prefix.
    if value.len() < 6 {
        return Err(invalid());
    }
    let list_len = usize::from(u16::from_be_bytes([value[0], value[1]]));
    if list_len + 2 != value.len() {
        return Err(invalid());
    }

    let mut pos = 2usize;
    while pos < value.len() {
        if value.len() - pos < 4 {
            return Err(invalid());
        }
        let header_end = pos + 4;
        let cfg_len = usize::from(u16::from_be_bytes([value[pos + 2], value[pos + 3]]));
        if cfg_len > value.len() - header_end {
            return Err(invalid());
        }
        pos = header_end + cfg_len;
    }

    Ok(())
}

/// Validate a `dohpath` relative UTF-8 URI Template per RFC 9461 §5, RFC 6570,
/// RFC 8484 §§4.1 & 6, and RFC 9113 §8.3.1:
///
/// - non-empty relative URI Template (no `//` network-path reference and no
///   leading `scheme:`),
/// - valid RFC 6570 literal characters (excluding `#`, `[`, and `]`, which
///   would expand unescaped into invalid HTTP `:path` characters) and
///   `{[op] varspec *("," varspec)}` expressions with no reserved operators
///   and no `#` fragment expression that expands when `"dns"` is defined,
/// - contains at least one `"dns"` variable, and
/// - produces a `:path` beginning with `/` (and not `//`) under both RFC 8484
///   GET (`dns` defined) and POST (`dns` undefined) expansion.
fn validate_dohpath(template: &str) -> Result<(), DnsError> {
    let invalid = || {
        DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::DOHPATH.to_u16(),
        })
    };

    //= references/rfc/rfc9461.txt#section-5
    //# The URI Template MUST contain a "dns" variable, and MUST be chosen
    //# such that the result after DoH URI Template expansion (Section 6 of
    //# [RFC8484]) is always a valid and functional ":path" value ([RFC9113],
    //# Section 8.3.1).
    if template.is_empty() || template.starts_with("//") {
        return Err(invalid());
    }

    let bytes = template.as_bytes();
    let mut pos = 0usize;
    let mut has_dns_var = false;
    let mut get_prefix = PrefixPair::default();
    let mut post_prefix = PrefixPair::default();

    while pos < bytes.len() {
        let byte = bytes[pos];
        if byte == b'{' {
            let expr_start = pos + 1;
            let Some(rel_close) = bytes[expr_start..].iter().position(|&b| b == b'}') else {
                return Err(invalid());
            };
            let expr_end = expr_start + rel_close;
            let expr = &template[expr_start..expr_end];
            let (expr_has_dns, expr_prefix) = parse_uri_template_expression(expr)?;
            has_dns_var |= expr_has_dns;
            for b in expr_prefix.into_iter().flatten() {
                get_prefix.push(b);
            }
            // In RFC 8484 §4.1 POST expansion, no variables are defined so
            // every `{...}` expression expands to the empty string.
            pos = expr_end + 1;
        } else if byte == b'}' {
            return Err(invalid());
        } else if byte == b'%' {
            if pos + 2 >= bytes.len()
                || !bytes[pos + 1].is_ascii_hexdigit()
                || !bytes[pos + 2].is_ascii_hexdigit()
            {
                return Err(invalid());
            }
            get_prefix.push(b'%');
            get_prefix.push(bytes[pos + 1]);
            post_prefix.push(b'%');
            post_prefix.push(bytes[pos + 1]);
            pos += 3;
        } else if byte < 0x80 {
            if !is_rfc6570_path_literal_ascii(byte) {
                return Err(invalid());
            }
            get_prefix.push(byte);
            post_prefix.push(byte);
            pos += 1;
        } else {
            let ch = template[pos..].chars().next().ok_or_else(invalid)?;
            if !is_rfc6570_unicode_literal(ch) {
                return Err(invalid());
            }
            // RFC 6570 §3.1 percent-encodes non-ASCII literals on expansion.
            get_prefix.push(b'%');
            get_prefix.push(b'8');
            post_prefix.push(b'%');
            post_prefix.push(b'8');
            pos += ch.len_utf8();
        }
    }

    if !has_dns_var || !get_prefix.is_origin_path() || !post_prefix.is_origin_path() {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Default)]
struct PrefixPair {
    bytes: [u8; 2],
    len: usize,
}

impl PrefixPair {
    fn push(&mut self, byte: u8) {
        if self.len < 2 {
            self.bytes[self.len] = byte;
            self.len += 1;
        }
    }

    const fn is_origin_path(&self) -> bool {
        self.len >= 1 && self.bytes[0] == b'/' && !(self.len >= 2 && self.bytes[1] == b'/')
    }
}

#[derive(Clone, Copy)]
enum UriTemplateOperator {
    Plus,
    Hash,
    Dot,
    Slash,
    Semi,
    Query,
    Amp,
}

/// Parse the body inside `{...}` per RFC 6570 §§2.2–2.4, rejecting RFC 6570
/// reserved operators and any `#` fragment expression that expands when `dns`
/// is defined. Returns `(contains_dns, first_two_expanded_bytes_when_dns_defined)`.
fn parse_uri_template_expression(expr: &str) -> Result<(bool, [Option<u8>; 2]), DnsError> {
    let invalid = || {
        DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::DOHPATH.to_u16(),
        })
    };

    if expr.is_empty() {
        return Err(invalid());
    }

    let first = expr.as_bytes()[0];
    let (operator, varlist) = match first {
        b'+' => (Some(UriTemplateOperator::Plus), &expr[1..]),
        b'#' => (Some(UriTemplateOperator::Hash), &expr[1..]),
        b'.' => (Some(UriTemplateOperator::Dot), &expr[1..]),
        b'/' => (Some(UriTemplateOperator::Slash), &expr[1..]),
        b';' => (Some(UriTemplateOperator::Semi), &expr[1..]),
        b'?' => (Some(UriTemplateOperator::Query), &expr[1..]),
        b'&' => (Some(UriTemplateOperator::Amp), &expr[1..]),
        // RFC 6570 §2.2 reserved operators have no defined expansion semantics.
        b'=' | b',' | b'!' | b'@' | b'|' => return Err(invalid()),
        _ => (None, expr),
    };

    if varlist.is_empty() {
        return Err(invalid());
    }

    let mut has_dns = false;
    for varspec in varlist.split(',') {
        let varname = parse_uri_template_varspec(varspec)?;
        if varname == "dns" {
            has_dns = true;
        }
    }

    // In DoH GET expansion (RFC 8484 §6), only `dns` is defined (a non-empty
    // base64url string starting with `[A-Za-z0-9_-]`). If `dns` is absent from
    // this expression, the expression expands to empty.
    let expanded_prefix = if !has_dns {
        [None, None]
    } else {
        match operator {
            // `#` emits a URI fragment when `dns` is defined, invalid in HTTP `:path`.
            Some(UriTemplateOperator::Hash) => return Err(invalid()),
            Some(UriTemplateOperator::Dot) => [Some(b'.'), Some(b'A')],
            Some(UriTemplateOperator::Slash) => [Some(b'/'), Some(b'A')],
            Some(UriTemplateOperator::Semi) => [Some(b';'), Some(b'd')],
            Some(UriTemplateOperator::Query) => [Some(b'?'), Some(b'd')],
            Some(UriTemplateOperator::Amp) => [Some(b'&'), Some(b'd')],
            Some(UriTemplateOperator::Plus) | None => [Some(b'A'), Some(b'A')],
        }
    };

    Ok((has_dns, expanded_prefix))
}

fn parse_uri_template_varspec(varspec: &str) -> Result<&str, DnsError> {
    let invalid = || {
        DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: SvcParamKey::DOHPATH.to_u16(),
        })
    };

    if varspec.is_empty() {
        return Err(invalid());
    }

    let varname = if let Some(stripped) = varspec.strip_suffix('*') {
        stripped
    } else if let Some((name, max_len)) = varspec.split_once(':') {
        // RFC 6570 §2.4.1: max-length = %x31-39 0*3DIGIT (1..=9999)
        let max_bytes = max_len.as_bytes();
        if max_bytes.is_empty()
            || max_bytes.len() > 4
            || !(b'1'..=b'9').contains(&max_bytes[0])
            || !max_bytes[1..].iter().all(u8::is_ascii_digit)
        {
            return Err(invalid());
        }
        name
    } else {
        varspec
    };

    if !is_valid_uri_template_varname(varname) {
        return Err(invalid());
    }
    Ok(varname)
}

fn is_valid_uri_template_varname(varname: &str) -> bool {
    if varname.is_empty() {
        return false;
    }
    // RFC 6570 §2.3: varname = varchar *( ["."] varchar )
    //                varchar = ALPHA / DIGIT / "_" / pct-encoded
    let bytes = varname.as_bytes();
    let mut pos = 0usize;
    let mut expect_varchar = true;
    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b'.' {
            if expect_varchar {
                return false;
            }
            expect_varchar = true;
            pos += 1;
        } else if b == b'%' {
            if pos + 2 >= bytes.len()
                || !bytes[pos + 1].is_ascii_hexdigit()
                || !bytes[pos + 2].is_ascii_hexdigit()
            {
                return false;
            }
            expect_varchar = false;
            pos += 3;
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            expect_varchar = false;
            pos += 1;
        } else {
            return false;
        }
    }
    !expect_varchar
}

/// RFC 6570 §2.1 ASCII `literals`, excluding `#`, `[`, and `]` (copied
/// verbatim by RFC 6570 §3.1 and invalid unescaped in HTTP `:path` per
/// RFC 3986 §§3.3–3.4 and RFC 9113 §8.3.1).
const fn is_rfc6570_path_literal_ascii(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'('..=b';' | b'=' | b'?'..=b'Z' | b'_' | b'a'..=b'z' | b'~'
    )
}

/// RFC 6570 §2.1 `ucschar` and `iprivate` (from RFC 3987 §2.2).
const fn is_rfc6570_unicode_literal(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x00A0..=0xD7FF
            | 0xF900..=0xFDCF
            | 0xFDF0..=0xFFEF
            | 0x1_0000..=0x1_FFFD
            | 0x2_0000..=0x2_FFFD
            | 0x3_0000..=0x3_FFFD
            | 0x4_0000..=0x4_FFFD
            | 0x5_0000..=0x5_FFFD
            | 0x6_0000..=0x6_FFFD
            | 0x7_0000..=0x7_FFFD
            | 0x8_0000..=0x8_FFFD
            | 0x9_0000..=0x9_FFFD
            | 0xA_0000..=0xA_FFFD
            | 0xB_0000..=0xB_FFFD
            | 0xC_0000..=0xC_FFFD
            | 0xD_0000..=0xD_FFFD
            | 0xE_1000..=0xE_FFFD
            | 0xE000..=0xF8FF
            | 0xF_0000..=0xF_FFFD
            | 0x10_0000..=0x10_FFFD
    )
}

fn encode_svc_param(param: &SvcParam, out: &mut Vec<u8>) {
    out.extend_from_slice(&param.key().to_u16().to_be_bytes());
    let len_pos = out.len();
    out.extend_from_slice(&[0u8; 2]);
    let value_start = out.len();

    match param {
        SvcParam::Mandatory(keys) => {
            for &key in keys {
                out.extend_from_slice(&key.to_u16().to_be_bytes());
            }
        }
        SvcParam::Alpn(ids) => {
            for id in ids {
                out.push(id.len() as u8);
                out.extend_from_slice(id);
            }
        }
        SvcParam::NoDefaultAlpn => {}
        SvcParam::Port(port) => out.extend_from_slice(&port.to_be_bytes()),
        SvcParam::Ipv4Hint(addrs) => {
            for addr in addrs {
                out.extend_from_slice(&addr.octets());
            }
        }
        SvcParam::Ech(bytes) => out.extend_from_slice(bytes),
        SvcParam::Ipv6Hint(addrs) => {
            for addr in addrs {
                out.extend_from_slice(&addr.octets());
            }
        }
        SvcParam::DohPath(template) => out.extend_from_slice(template.as_bytes()),
        SvcParam::Unknown { value, .. } => out.extend_from_slice(value),
    }

    // Safe: `validate_record_params` already verified `encoded_value_len() <= u16::MAX`.
    let value_len = (out.len() - value_start) as u16;
    out[len_pos..len_pos + 2].copy_from_slice(&value_len.to_be_bytes());
}
