//! The error type shared by every parser and encoder.

use core::fmt;

/// The length a message type requires of `dwLength`, used in [`Error::BadLength`].
///
/// Source: the `dwLength` rows of the message tables in CCID 1.1 §6.1 and §6.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LengthRule {
    /// Exactly this many bytes after the header.
    Exactly(u32),
    /// One of these lengths.
    OneOf(&'static [u32]),
}

/// Everything that can go wrong while parsing or encoding a message.
///
/// Source: the failure rules of CCID 1.1 §6.2.7. A short buffer is always
/// [`Error::Truncated`]: per CCID 1.1 §6.2.7 a host "shall interpret" a short packet ending
/// an incomplete message as a failed command with `CMD_ABORTED`, but that mapping belongs to
/// the caller, not to the codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Fewer bytes than the header (10 for bulk, as many as the layout needs for interrupt)
    /// or than `10 + dwLength`.
    Truncated {
        /// Bytes the message needs.
        needed: usize,
        /// Bytes that were supplied.
        have: usize,
    },
    /// More bytes than the single message the buffer was supposed to hold.
    TrailingBytes {
        /// Number of surplus bytes.
        extra: usize,
    },
    /// The first byte is not a `bMessageType` of CCID 1.1 Tables 6.1-1, 6.2-1 or 6.3-1.
    UnknownMessageType(u8),
    /// The type byte is valid, but for another direction than the parser handles.
    WrongDirection(u8),
    /// `dwLength` violates the length this message type requires.
    BadLength {
        /// The `bMessageType` that was being parsed.
        message_type: u8,
        /// What the specification requires.
        expected: LengthRule,
        /// What the header said.
        got: u32,
    },
    /// `dwLength` exceeds `Limits::max_message_len - 10`.
    TooLong {
        /// The `dwLength` found.
        dw_length: u32,
        /// The largest `dwLength` that was allowed.
        limit: usize,
    },
    /// An enumerated field has a value outside the specified set. The `offset` is the byte
    /// offset in the message, which is also what a device reports in `bError`
    /// (CCID 1.1 §6.2.7).
    BadFieldValue {
        /// Specification name of the field.
        field: &'static str,
        /// Byte offset of the field from the start of the message.
        offset: usize,
        /// The offending value.
        value: u32,
    },
    /// A reserved (RFU) byte is non-zero and `Limits::strict_rfu` is set.
    ReservedNonZero {
        /// Byte offset of the field from the start of the message.
        offset: usize,
    },
    /// `bProtocolNum` and `dwLength` disagree: T=0 needs 5 bytes, T=1 needs 7.
    ProtocolStructureMismatch {
        /// The `bProtocolNum` found.
        protocol_num: u8,
        /// The `dwLength` found.
        dw_length: u32,
    },
    /// A PIN operation structure is shorter than its own layout.
    PinStructureTruncated {
        /// Bytes of `abData` the structure needs.
        needed: usize,
        /// Bytes of `abData` that were present.
        have: usize,
    },
    /// The payload does not fit in a `u32` `dwLength`.
    PayloadTooLarge,
    /// The output buffer is too small.
    BufferTooSmall {
        /// Bytes the message needs.
        needed: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated { needed, have } => {
                write!(f, "truncated message: need {needed} bytes, have {have}")
            }
            Error::TrailingBytes { extra } => write!(f, "{extra} trailing bytes after the message"),
            Error::UnknownMessageType(t) => write!(f, "unknown bMessageType {t:#04x}"),
            Error::WrongDirection(t) => {
                write!(f, "bMessageType {t:#04x} is for the other direction")
            }
            Error::BadLength {
                message_type,
                expected,
                got,
            } => write!(
                f,
                "bMessageType {message_type:#04x}: dwLength {got} violates {expected:?}"
            ),
            Error::TooLong { dw_length, limit } => {
                write!(f, "dwLength {dw_length} exceeds the limit {limit}")
            }
            Error::BadFieldValue {
                field,
                offset,
                value,
            } => write!(f, "{field} at offset {offset} has invalid value {value:#x}"),
            Error::ReservedNonZero { offset } => {
                write!(f, "reserved byte at offset {offset} is not zero")
            }
            Error::ProtocolStructureMismatch {
                protocol_num,
                dw_length,
            } => write!(
                f,
                "bProtocolNum {protocol_num:#04x} does not match dwLength {dw_length}"
            ),
            Error::PinStructureTruncated { needed, have } => {
                write!(f, "PIN structure needs {needed} bytes, have {have}")
            }
            Error::PayloadTooLarge => f.write_str("payload too large for dwLength"),
            Error::BufferTooSmall { needed } => {
                write!(f, "output buffer too small, need {needed} bytes")
            }
        }
    }
}

impl core::error::Error for Error {}
