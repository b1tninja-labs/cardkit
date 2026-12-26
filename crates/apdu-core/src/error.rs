//! The error type of the crate.

use core::fmt;

/// Why an encode, parse or configuration call failed.
///
/// Every variant is a distinct condition; none is a catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The command data is longer than the chosen [`Form`](crate::Form) can carry
    /// (255 bytes short, 65535 extended).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1 (Nc up to 255 short, 65 535 extended); the short limit also follows from the
    /// 1-byte Lc of CCID 1.1 §7.3 and `Lc = 'FF'` in SP 800-73-5 Part 2 Table 24.
    DataTooLong {
        /// Length of the data supplied.
        len: usize,
        /// Largest length the form allows.
        max: usize,
    },
    /// Le is 0 or larger than the chosen form allows (256 short, 65536 extended).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1 (Ne 1 to 256 short, 1 to 65 536 extended; the wire value zero means the
    /// maximum, so Ne itself is never 0).
    LeOutOfRange {
        /// The Le supplied, as a byte count.
        le: u32,
        /// Largest Le the form allows.
        max: u32,
    },
    /// The output buffer cannot hold the encoded APDU. Nothing was written.
    BufferTooSmall {
        /// Bytes the encoding needs.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
    /// A command APDU needs at least the 4 header bytes `CLA INS P1 P2`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.1.1 (the header of four bytes is mandatory); SP 800-73-5 Part 2 §3 lists all four
    /// header bytes in every command syntax.
    CommandTooShort,
    /// The bytes after the header do not match any of the ISO command cases, so the
    /// length-decoding rule cannot be applied.
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.1.3 (Table 13: any other command APDU is invalid).
    BadCommandLength,
    /// A response APDU needs at least the two status bytes `SW1 SW2`.
    ///
    /// Source: SP 800-73-5 Part 2 §3.1.2 (`SW1-SW2` follows the data field); CCID 1.1 §7.3
    /// (`abData = (Data, SW1, SW2)`).
    ResponseTooShort,
    /// The chunk length of a [`Fragmenter`](crate::Fragmenter) is 0 or above 255.
    InvalidChunkLen {
        /// The chunk length supplied.
        len: usize,
    },
    /// A BER-TLV data object needs more than one ENVELOPE `C3`, which takes command chaining, and the class
    /// byte is not interindustry, where no chaining bit is defined.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.2 (an unchained odd-INS data field is BER-TLV by itself), §5.1.1.1.
    ChainingClass {
        /// The class byte supplied.
        cla: u8,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DataTooLong { len, max } => {
                write!(f, "data of {len} bytes exceeds the {max} the form allows")
            }
            Self::LeOutOfRange { le, max } => write!(f, "Le {le} is outside 1..={max}"),
            Self::BufferTooSmall { needed, available } => {
                write!(f, "buffer of {available} bytes cannot hold {needed}")
            }
            Self::CommandTooShort => f.write_str("command APDU shorter than its 4-byte header"),
            Self::BadCommandLength => f.write_str("command APDU body matches no ISO case"),
            Self::ResponseTooShort => f.write_str("response APDU shorter than its 2 status bytes"),
            Self::InvalidChunkLen { len } => write!(f, "chunk length {len} is outside 1..=255"),
            Self::ChainingClass { cla } => {
                write!(
                    f,
                    "class {cla:02X} has no chaining bit to split the data object with"
                )
            }
        }
    }
}

impl core::error::Error for Error {}
