use crate::dns::{DnsError, DnsWireKind};

/// Fixed byte length of a DNS message header (RFC 1035 §4.1.1).
pub(crate) const HEADER_LEN: usize = 12;

const MAX_OPCODE: u8 = 0x0F;
const MAX_EXTENDED_RCODE: u16 = 0x0FFF;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_SHIFT: u16 = 11;
const FLAG_OPCODE_MASK: u16 = 0x000F;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_Z: u16 = 0x0040;
const FLAG_AD: u16 = 0x0020;
const FLAG_CD: u16 = 0x0010;
const FLAG_RCODE_MASK: u16 = 0x000F;

/// DNS header 4-bit operation code (RFC 1035 §4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Opcode {
    Query,
    IQuery,
    Status,
    Notify,
    Update,
    Unknown(u8),
}

impl Opcode {
    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Query,
            1 => Self::IQuery,
            2 => Self::Status,
            4 => Self::Notify,
            5 => Self::Update,
            other => Self::Unknown(other),
        }
    }

    pub(crate) const fn raw_u8(self) -> u8 {
        match self {
            Self::Query => 0,
            Self::IQuery => 1,
            Self::Status => 2,
            Self::Notify => 4,
            Self::Update => 5,
            Self::Unknown(other) => other,
        }
    }

    pub(crate) fn to_u8(self) -> Result<u8, DnsError> {
        let code = self.raw_u8();
        if code > MAX_OPCODE {
            return Err(DnsError::Wire(DnsWireKind::InvalidOpcode(code)));
        }
        Ok(code)
    }
}

/// DNS 12-bit response code combining the 4-bit header field and 8-bit EDNS0
/// extended RCODE (RFC 1035 §4.1.1, RFC 6891 §6.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Rcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    YxDomain,
    YxRrSet,
    NxRrSet,
    NotAuth,
    NotZone,
    BadVers,
    Unknown(u16),
}

impl Rcode {
    pub(crate) const fn from_u16(raw: u16) -> Self {
        match raw {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            6 => Self::YxDomain,
            7 => Self::YxRrSet,
            8 => Self::NxRrSet,
            9 => Self::NotAuth,
            10 => Self::NotZone,
            16 => Self::BadVers,
            other => Self::Unknown(other),
        }
    }

    /// Combine the 4-bit header RCODE and 8-bit OPT extended RCODE into a
    /// 12-bit RCODE (RFC 6891 §6.1.3).
    pub(crate) const fn from_parts(header_low4: u8, opt_extended_high8: u8) -> Self {
        let combined = ((opt_extended_high8 as u16) << 4) | ((header_low4 & 0x0F) as u16);
        Self::from_u16(combined)
    }

    pub(crate) const fn raw_u16(self) -> u16 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::YxDomain => 6,
            Self::YxRrSet => 7,
            Self::NxRrSet => 8,
            Self::NotAuth => 9,
            Self::NotZone => 10,
            Self::BadVers => 16,
            Self::Unknown(other) => other,
        }
    }

    pub(crate) fn to_u16(self) -> Result<u16, DnsError> {
        let code = self.raw_u16();
        if code > MAX_EXTENDED_RCODE {
            return Err(DnsError::Wire(DnsWireKind::InvalidRcode(code)));
        }
        Ok(code)
    }

    pub(crate) fn low_nibble(self) -> Result<u8, DnsError> {
        self.to_u16().map(|code| (code & 0x0F) as u8)
    }

    pub(crate) fn extended_upper(self) -> Result<u8, DnsError> {
        self.to_u16().map(|code| (code >> 4) as u8)
    }
}

/// Fixed 12-byte DNS message header (RFC 1035 §4.1.1, RFC 4035 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Header {
    pub(crate) id: u16,
    pub(crate) qr: bool,
    pub(crate) opcode: Opcode,
    pub(crate) aa: bool,
    pub(crate) tc: bool,
    pub(crate) rd: bool,
    pub(crate) ra: bool,
    pub(crate) z: bool,
    pub(crate) ad: bool,
    pub(crate) cd: bool,
    pub(crate) rcode: Rcode,
    pub(crate) qdcount: u16,
    pub(crate) ancount: u16,
    pub(crate) nscount: u16,
    pub(crate) arcount: u16,
}

impl Header {
    /// Construct a standard query header with recursion desired (`RD=1`).
    pub(crate) const fn new_query(id: u16) -> Self {
        Self {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// Encode this header using explicit section counts and the 4-bit base
    /// RCODE nibble.
    pub(crate) fn encode_with_counts(
        &self,
        qdcount: u16,
        ancount: u16,
        nscount: u16,
        arcount: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), DnsError> {
        let opcode_bits = u16::from(self.opcode.to_u8()?);
        let rcode_low = u16::from(self.rcode.low_nibble()?);
        let mut flags = (opcode_bits << FLAG_OPCODE_SHIFT) | rcode_low;
        if self.qr {
            flags |= FLAG_QR;
        }
        if self.aa {
            flags |= FLAG_AA;
        }
        if self.tc {
            flags |= FLAG_TC;
        }
        if self.rd {
            flags |= FLAG_RD;
        }
        if self.ra {
            flags |= FLAG_RA;
        }
        if self.z {
            flags |= FLAG_Z;
        }
        if self.ad {
            flags |= FLAG_AD;
        }
        if self.cd {
            flags |= FLAG_CD;
        }

        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qdcount.to_be_bytes());
        out.extend_from_slice(&ancount.to_be_bytes());
        out.extend_from_slice(&nscount.to_be_bytes());
        out.extend_from_slice(&arcount.to_be_bytes());
        Ok(())
    }
}

/// Decode the fixed 12-byte DNS header from the start of `bytes`.
pub(crate) fn decode_header(bytes: &[u8]) -> Result<Header, DnsError> {
    if bytes.len() < HEADER_LEN {
        return Err(DnsError::Wire(DnsWireKind::TruncatedHeader {
            actual: bytes.len(),
        }));
    }

    let id = read_be_u16(bytes, 0)?;
    let flags = read_be_u16(bytes, 2)?;
    let qdcount = read_be_u16(bytes, 4)?;
    let ancount = read_be_u16(bytes, 6)?;
    let nscount = read_be_u16(bytes, 8)?;
    let arcount = read_be_u16(bytes, 10)?;

    let opcode_raw = ((flags >> FLAG_OPCODE_SHIFT) & FLAG_OPCODE_MASK) as u8;
    let rcode_raw = flags & FLAG_RCODE_MASK;

    Ok(Header {
        id,
        qr: (flags & FLAG_QR) != 0,
        opcode: Opcode::from_u8(opcode_raw),
        aa: (flags & FLAG_AA) != 0,
        tc: (flags & FLAG_TC) != 0,
        rd: (flags & FLAG_RD) != 0,
        ra: (flags & FLAG_RA) != 0,
        z: (flags & FLAG_Z) != 0,
        ad: (flags & FLAG_AD) != 0,
        cd: (flags & FLAG_CD) != 0,
        rcode: Rcode::from_u16(rcode_raw),
        qdcount,
        ancount,
        nscount,
        arcount,
    })
}

pub(super) fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16, DnsError> {
    let end = offset
        .checked_add(2)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    Ok(u16::from_be_bytes(arr))
}

pub(super) fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, DnsError> {
    let end = offset
        .checked_add(4)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    Ok(u32::from_be_bytes(arr))
}
