//! The initial data string recovery of ISO/IEC 7816-4:2005 §8.1.2: what the initial access data (compact header
//! `4Y` in the historical bytes, tag `44` in EF.ATR) says the first command after the Answer-to-Reset is.
//!
//! Source: ISO/IEC 7816-4:2005 §8.1.1.2.4, §8.1.2 and Table 89, read from the PDF with `pdftotext -raw`. The
//! standard defines the data element for a length of one, two, or five or more bytes; lengths 0, 3 and 4 are not
//! defined in the text read and are refused here.

use core::fmt;

use crate::{Command, Error};

/// The command a data element of initial access data stands for.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.2, Table 89.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialAccess<'a> {
    /// Length one: READ BINARY, `CLA INS P1 P2` = `00B0 0000`, Le = the byte.
    ReadBinary {
        /// The Le byte; `00` means 256 as in any short Le field.
        le: u8,
    },
    /// Length two, bit 8 of the first byte set: READ BINARY of a transparent EF by short identifier, `00B0`,
    /// P1 = the first byte, P2 = `00`, Le = the second byte.
    ReadBinaryShortEf {
        /// The short EF identifier, bits 5 to 1 of the first byte.
        sfi: u8,
        /// The Le byte; `00` means 256.
        le: u8,
    },
    /// Length two, bit 8 clear: READ RECORD(S) of a record EF by short identifier, `00B2 01`, P2 = the
    /// identifier in bits 8 to 4 and `110` in bits 3 to 1, Le = the second byte.
    ReadRecord {
        /// The short EF identifier, bits 5 to 1 of the first byte.
        sfi: u8,
        /// The Le byte; `00` means 256.
        le: u8,
    },
    /// Length five or more: the bytes are the command APDU.
    Apdu(&'a [u8]),
}

/// Why initial access data did not read.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.2, Table 89.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialAccessError {
    /// A length of 0, 3 or 4: not defined.
    LengthNotDefined(usize),
    /// Bits 7 and 6 of the first byte of a two-byte element are not `00`: "any other value is reserved for future
    /// use" (Table 89).
    ReservedBits(u8),
}

impl fmt::Display for InitialAccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::LengthNotDefined(n) => {
                write!(f, "initial access data of {n} bytes is not defined")
            }
            Self::ReservedBits(b) => write!(
                f,
                "first byte {b:02X} of initial access data has reserved bits 7 and 6 set"
            ),
        }
    }
}

impl core::error::Error for InitialAccessError {}

impl<'a> InitialAccess<'a> {
    /// Reads the value field of an initial access data element.
    ///
    /// # Errors
    ///
    /// [`InitialAccessError`].
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.2, Table 89.
    pub const fn from_value(value: &'a [u8]) -> Result<Self, InitialAccessError> {
        match value {
            [le] => Ok(Self::ReadBinary { le: *le }),
            [first, le] => {
                if *first & 0x60 != 0 {
                    return Err(InitialAccessError::ReservedBits(*first));
                }
                let sfi = *first & 0x1F;
                if *first & 0x80 != 0 {
                    Ok(Self::ReadBinaryShortEf { sfi, le: *le })
                } else {
                    Ok(Self::ReadRecord { sfi, le: *le })
                }
            }
            _ if value.len() >= 5 => Ok(Self::Apdu(value)),
            _ => Err(InitialAccessError::LengthNotDefined(value.len())),
        }
    }

    /// The command APDU to submit.
    ///
    /// # Errors
    ///
    /// [`Error`] when five or more bytes are not a command APDU.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.2.
    pub fn command(&self) -> Result<Command<'a>, Error> {
        let le = |b: u8| if b == 0 { 256 } else { u32::from(b) };
        match *self {
            Self::ReadBinary { le: b } => Ok(Command::new(0x00, 0xB0, 0x00, 0x00).with_le(le(b))),
            Self::ReadBinaryShortEf { sfi, le: b } => {
                Ok(Command::new(0x00, 0xB0, 0x80 | sfi, 0x00).with_le(le(b)))
            }
            Self::ReadRecord { sfi, le: b } => {
                Ok(Command::new(0x00, 0xB2, 0x01, (sfi << 3) | 0b110).with_le(le(b)))
            }
            Self::Apdu(bytes) => Command::parse(bytes).map(|(c, _)| c),
        }
    }
}
