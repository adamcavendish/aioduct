use serde::{Deserialize, Serialize};

use super::piece::bitfield::{BitfieldMan, MAX_BITFIELD_BYTES};

pub const CONTROL_FILE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFileValidationError {
    UnsupportedVersion(u32),
    ZeroPieceLength,
    PieceCountOverflow,
    BitfieldTooLarge { bytes: usize, max: usize },
    BitfieldLengthMismatch { actual: usize, expected: usize },
    InvalidBitfieldHex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFile {
    pub version: u32,
    pub url: String,
    pub total_length: u64,
    pub piece_length: u32,
    pub bitfield: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl ControlFile {
    pub fn from_json_str(content: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(content)
    }

    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn validate(&self) -> Result<(), ControlFileValidationError> {
        if self.version != CONTROL_FILE_VERSION {
            return Err(ControlFileValidationError::UnsupportedVersion(self.version));
        }
        if self.piece_length == 0 {
            return Err(ControlFileValidationError::ZeroPieceLength);
        }
        let total_pieces_u64 = self.total_length.div_ceil(self.piece_length as u64);
        let total_pieces = u32::try_from(total_pieces_u64)
            .map_err(|_| ControlFileValidationError::PieceCountOverflow)?;
        let byte_count = (total_pieces as usize).div_ceil(8);
        if byte_count > MAX_BITFIELD_BYTES {
            return Err(ControlFileValidationError::BitfieldTooLarge {
                bytes: byte_count,
                max: MAX_BITFIELD_BYTES,
            });
        }
        let expected_hex_len = byte_count
            .checked_mul(2)
            .ok_or(ControlFileValidationError::PieceCountOverflow)?;
        if self.bitfield.len() != expected_hex_len {
            return Err(ControlFileValidationError::BitfieldLengthMismatch {
                actual: self.bitfield.len(),
                expected: expected_hex_len,
            });
        }
        if !self.bitfield.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ControlFileValidationError::InvalidBitfieldHex);
        }
        Ok(())
    }

    pub fn decode_bitfield(&self) -> Option<BitfieldMan> {
        self.validate().ok()?;
        BitfieldMan::from_hex(&self.bitfield, self.total_length, self.piece_length)
    }
}
