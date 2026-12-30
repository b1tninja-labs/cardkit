//! The 10 byte bulk header, the message type constants and the parser configuration.

use crate::proto::error::{Error, LengthRule};

/// Length of the Bulk-OUT and Bulk-IN header in bytes.
///
/// Source: CCID 1.1 §6, "the header is 10 bytes". `dwLength` does not include it.
pub const HEADER_LEN: usize = 10;

/// A slot number, `bSlot` (CCID 1.1 §6.1, offset 5).
pub type Slot = u8;

/// A sequence number, `bSeq` (CCID 1.1 §6.1, offset 6). Free running; wraps from `FFh` to 00h.
pub type Seq = u8;

/// `bMessageType` values.
pub mod message_type {
    /// `PC_to_RDR_IccPowerOn`, CCID 1.1 §6.1.1.
    pub const PC_TO_RDR_ICC_POWER_ON: u8 = 0x62;
    /// `PC_to_RDR_IccPowerOff`, CCID 1.1 §6.1.2.
    pub const PC_TO_RDR_ICC_POWER_OFF: u8 = 0x63;
    /// `PC_to_RDR_GetSlotStatus`, CCID 1.1 §6.1.3.
    pub const PC_TO_RDR_GET_SLOT_STATUS: u8 = 0x65;
    /// `PC_to_RDR_XfrBlock`, CCID 1.1 §6.1.4.
    pub const PC_TO_RDR_XFR_BLOCK: u8 = 0x6F;
    /// `PC_to_RDR_GetParameters`, CCID 1.1 §6.1.5.
    pub const PC_TO_RDR_GET_PARAMETERS: u8 = 0x6C;
    /// `PC_to_RDR_ResetParameters`, CCID 1.1 §6.1.6.
    pub const PC_TO_RDR_RESET_PARAMETERS: u8 = 0x6D;
    /// `PC_to_RDR_SetParameters`, CCID 1.1 §6.1.7.
    pub const PC_TO_RDR_SET_PARAMETERS: u8 = 0x61;
    /// `PC_to_RDR_Escape`, CCID 1.1 §6.1.8.
    pub const PC_TO_RDR_ESCAPE: u8 = 0x6B;
    /// `PC_to_RDR_IccClock`, CCID 1.1 §6.1.9.
    pub const PC_TO_RDR_ICC_CLOCK: u8 = 0x6E;
    /// `PC_to_RDR_T0APDU`, CCID 1.1 §6.1.10.
    pub const PC_TO_RDR_T0_APDU: u8 = 0x6A;
    /// `PC_to_RDR_Secure`, CCID 1.1 §6.1.11.
    pub const PC_TO_RDR_SECURE: u8 = 0x69;
    /// `PC_to_RDR_Mechanical`, CCID 1.1 §6.1.12.
    pub const PC_TO_RDR_MECHANICAL: u8 = 0x71;
    /// `PC_to_RDR_Abort`, CCID 1.1 §6.1.13.
    pub const PC_TO_RDR_ABORT: u8 = 0x72;
    /// `PC_to_RDR_SetDataRateAndClockFrequency`, CCID 1.1 §6.1.14.
    pub const PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQUENCY: u8 = 0x73;

    /// `RDR_to_PC_DataBlock`, CCID 1.1 §6.2.1.
    pub const RDR_TO_PC_DATA_BLOCK: u8 = 0x80;
    /// `RDR_to_PC_SlotStatus`, CCID 1.1 §6.2.2.
    pub const RDR_TO_PC_SLOT_STATUS: u8 = 0x81;
    /// `RDR_to_PC_Parameters`, CCID 1.1 §6.2.3.
    pub const RDR_TO_PC_PARAMETERS: u8 = 0x82;
    /// `RDR_to_PC_Escape`, CCID 1.1 §6.2.4.
    pub const RDR_TO_PC_ESCAPE: u8 = 0x83;
    /// `RDR_to_PC_DataRateAndClockFrequency`, CCID 1.1 §6.2.5.
    pub const RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY: u8 = 0x84;

    /// `RDR_to_PC_NotifySlotChange`, CCID 1.1 §6.3.1 (Interrupt-IN).
    pub const RDR_TO_PC_NOTIFY_SLOT_CHANGE: u8 = 0x50;
    /// `RDR_to_PC_HardwareError`, CCID 1.1 §6.3.2 (Interrupt-IN).
    pub const RDR_TO_PC_HARDWARE_ERROR: u8 = 0x51;
}

/// Parser configuration.
///
/// The maximum message length is a property of the device (`dwMaxCCIDMessageLength` in the
/// class descriptor, CCID 1.1 §5.1), so the codec has no hard-coded limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted message including the 10 byte header. CCID 1.1 §5.1 gives, for
    /// extended APDU level, a value between `261 + 10` and `65544 + 10`. The default is the
    /// upper bound.
    pub max_message_len: usize,
    /// Reject non-zero reserved (RFU) bytes. CCID 1.1 §1.2 says they must be set to zero;
    /// the default is lenient because real devices differ. Encoders always write zero.
    pub strict_rfu: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_message_len: 65544 + HEADER_LEN,
            strict_rfu: false,
        }
    }
}

/// Which pipe a `bMessageType` belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    BulkOut,
    BulkIn,
    InterruptIn,
}

/// Classify a type byte against Tables 6.1-1, 6.2-1 and 6.3-1 of CCID 1.1.
pub(crate) fn direction(t: u8) -> Option<Direction> {
    use message_type::{
        PC_TO_RDR_ABORT, PC_TO_RDR_ESCAPE, PC_TO_RDR_GET_PARAMETERS, PC_TO_RDR_GET_SLOT_STATUS,
        PC_TO_RDR_ICC_CLOCK, PC_TO_RDR_ICC_POWER_OFF, PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_MECHANICAL,
        PC_TO_RDR_RESET_PARAMETERS, PC_TO_RDR_SECURE, PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQUENCY,
        PC_TO_RDR_SET_PARAMETERS, PC_TO_RDR_T0_APDU, PC_TO_RDR_XFR_BLOCK, RDR_TO_PC_DATA_BLOCK,
        RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY, RDR_TO_PC_ESCAPE, RDR_TO_PC_HARDWARE_ERROR,
        RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
    };
    match t {
        PC_TO_RDR_ICC_POWER_ON
        | PC_TO_RDR_ICC_POWER_OFF
        | PC_TO_RDR_GET_SLOT_STATUS
        | PC_TO_RDR_XFR_BLOCK
        | PC_TO_RDR_GET_PARAMETERS
        | PC_TO_RDR_RESET_PARAMETERS
        | PC_TO_RDR_SET_PARAMETERS
        | PC_TO_RDR_ESCAPE
        | PC_TO_RDR_ICC_CLOCK
        | PC_TO_RDR_T0_APDU
        | PC_TO_RDR_SECURE
        | PC_TO_RDR_MECHANICAL
        | PC_TO_RDR_ABORT
        | PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQUENCY => Some(Direction::BulkOut),
        RDR_TO_PC_DATA_BLOCK
        | RDR_TO_PC_SLOT_STATUS
        | RDR_TO_PC_PARAMETERS
        | RDR_TO_PC_ESCAPE
        | RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY => Some(Direction::BulkIn),
        RDR_TO_PC_NOTIFY_SLOT_CHANGE | RDR_TO_PC_HARDWARE_ERROR => Some(Direction::InterruptIn),
        _ => None,
    }
}

/// The 10 byte header common to Bulk-OUT and Bulk-IN messages.
///
/// Source: CCID 1.1 §6. Offsets: 0 `bMessageType`, 1..=4 `dwLength` (little endian), 5
/// `bSlot`, 6 `bSeq`, 7..=9 three message specific bytes. In a Bulk-IN message those are
/// `bStatus`, `bError` and one more byte (CCID 1.1 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `bMessageType`.
    pub message_type: u8,
    /// `dwLength`: bytes after the header.
    pub dw_length: u32,
    /// `bSlot`.
    pub slot: Slot,
    /// `bSeq`.
    pub seq: Seq,
    /// Bytes 7, 8 and 9.
    pub specific: [u8; 3],
}

impl Header {
    /// Read the first [`HEADER_LEN`] bytes of `buf`. Extra bytes are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than 10 bytes. The type byte is not
    /// validated here.
    pub fn parse(buf: &[u8]) -> Result<Header, Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Truncated {
                needed: HEADER_LEN,
                have: buf.len(),
            });
        }
        Ok(Header {
            message_type: buf[0],
            dw_length: u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
            slot: buf[5],
            seq: buf[6],
            specific: [buf[7], buf[8], buf[9]],
        })
    }

    /// The 10 wire bytes of this header.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let l = self.dw_length.to_le_bytes();
        [
            self.message_type,
            l[0],
            l[1],
            l[2],
            l[3],
            self.slot,
            self.seq,
            self.specific[0],
            self.specific[1],
            self.specific[2],
        ]
    }
}

/// Number of bytes a complete bulk message occupies, computed from its first 10 bytes.
///
/// A transport reassembling a transfer uses this to know how much more to read. Source:
/// CCID 1.1 §6, `dwLength` excludes the header.
///
/// # Errors
///
/// [`Error::Truncated`] for fewer than 10 bytes, [`Error::UnknownMessageType`] when the type
/// byte is not in CCID 1.1 Tables 6.1-1 or 6.2-1, [`Error::WrongDirection`] for an
/// Interrupt-IN type (those have no header), [`Error::PayloadTooLarge`] if the length does
/// not fit in `usize`.
pub fn bulk_frame_len(header: &[u8]) -> Result<usize, Error> {
    let h = Header::parse(header)?;
    match direction(h.message_type) {
        None => Err(Error::UnknownMessageType(h.message_type)),
        Some(Direction::InterruptIn) => Err(Error::WrongDirection(h.message_type)),
        Some(_) => usize::try_from(h.dw_length)
            .ok()
            .and_then(|n| n.checked_add(HEADER_LEN))
            .ok_or(Error::PayloadTooLarge),
    }
}

// ---- helpers shared by the parsers ----

/// Common checks of a bulk frame, run in a fixed order so errors are predictable:
/// header, type and direction, length rule, size limit, then truncation and trailing bytes.
pub(crate) struct Frame<'a> {
    pub header: Header,
    pub buf: &'a [u8],
}

impl<'a> Frame<'a> {
    pub(crate) fn parse(
        buf: &'a [u8],
        want: Direction,
        limits: &Limits,
        rule: impl Fn(u8) -> Option<LengthRule>,
    ) -> Result<Frame<'a>, Error> {
        let header = Header::parse(buf)?;
        match direction(header.message_type) {
            None => return Err(Error::UnknownMessageType(header.message_type)),
            Some(d) if d != want => return Err(Error::WrongDirection(header.message_type)),
            Some(_) => {}
        }
        if let Some(rule) = rule(header.message_type) {
            let ok = match rule {
                LengthRule::Exactly(n) => header.dw_length == n,
                LengthRule::OneOf(set) => set.contains(&header.dw_length),
            };
            if !ok {
                return Err(Error::BadLength {
                    message_type: header.message_type,
                    expected: rule,
                    got: header.dw_length,
                });
            }
        }
        let limit = limits.max_message_len.saturating_sub(HEADER_LEN);
        let dw = usize::try_from(header.dw_length).unwrap_or(usize::MAX);
        if dw > limit {
            return Err(Error::TooLong {
                dw_length: header.dw_length,
                limit,
            });
        }
        let total = HEADER_LEN + dw;
        if buf.len() < total {
            return Err(Error::Truncated {
                needed: total,
                have: buf.len(),
            });
        }
        if buf.len() > total {
            return Err(Error::TrailingBytes {
                extra: buf.len() - total,
            });
        }
        Ok(Frame { header, buf })
    }

    /// The bytes after the header, exactly `dwLength` of them.
    pub(crate) fn payload(&self) -> &'a [u8] {
        &self.buf[HEADER_LEN..]
    }

    /// With `strict_rfu`, fail if the byte at `offset` is not zero.
    pub(crate) fn rfu(&self, limits: &Limits, offset: usize) -> Result<(), Error> {
        if limits.strict_rfu && self.buf[offset] != 0 {
            Err(Error::ReservedNonZero { offset })
        } else {
            Ok(())
        }
    }
}

/// Total length of a message with `payload` bytes after the header, or an error if it does
/// not fit `dwLength` or the buffer.
pub(crate) fn check_fit(payload: usize, buf_len: usize) -> Result<(u32, usize), Error> {
    let dw = u32::try_from(payload).map_err(|_| Error::PayloadTooLarge)?;
    let total = payload
        .checked_add(HEADER_LEN)
        .ok_or(Error::PayloadTooLarge)?;
    if buf_len < total {
        return Err(Error::BufferTooSmall { needed: total });
    }
    Ok((dw, total))
}
