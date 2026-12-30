//! Interrupt-IN messages. They have no 10 byte header and no `dwLength`.

use crate::proto::error::Error;
use crate::proto::header::message_type as mt;

/// `bHardwareErrorCode` of `RDR_to_PC_HardwareError`.
///
/// Source: CCID 1.1 §6.3.2: a bitwise OR; 01h is overcurrent, "further error conditions and
/// values to be defined". Kept raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareErrorCode(pub u8);

impl HardwareErrorCode {
    /// 01h: overcurrent.
    pub const OVERCURRENT: u8 = 0x01;

    /// Whether the overcurrent bit is set.
    #[must_use]
    pub fn overcurrent(self) -> bool {
        self.0 & Self::OVERCURRENT != 0
    }
}

/// `bmSlotICCState` of `RDR_to_PC_NotifySlotChange`: two bits per slot.
///
/// Source: CCID 1.1 §6.3.1. Slot `n` uses bit `2n` (current state: 1 ICC present) and bit
/// `2n+1` (changed since the last message) of the little endian byte string: slot 0 is in
/// byte 0 bits 1..0, slot 3 in bits 7..6, slot 4 in byte 1 bits 1..0. Locations of slots
/// that do not exist read 00b.
///
/// The message carries no slot count (ambiguity A16): its length is the USB transfer length.
/// The bytes are kept as given and the caller asks about the slots it knows
/// (`bMaxSlotIndex + 1` from the class descriptor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotChanges<'a>(&'a [u8]);

impl<'a> SlotChanges<'a> {
    /// Wrap the `bmSlotICCState` bytes.
    #[must_use]
    pub fn from_bytes(bytes: &'a [u8]) -> SlotChanges<'a> {
        SlotChanges(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Bit `which` (0 current state, 1 changed) of `slot`. Four slots to a byte: no slot number
    /// is multiplied, so none overflows.
    fn bit(&self, slot: usize, which: usize) -> bool {
        self.0
            .get(slot / 4)
            .is_some_and(|b| (b >> (2 * (slot % 4) + which)) & 1 != 0)
    }

    /// Current state of `slot`: `true` if an ICC is present. A slot beyond the bytes reads
    /// `false`.
    #[must_use]
    pub fn present(&self, slot: usize) -> bool {
        self.bit(slot, 0)
    }

    /// Whether `slot` changed since the last message. A slot beyond the bytes reads `false`.
    #[must_use]
    pub fn changed(&self, slot: usize) -> bool {
        self.bit(slot, 1)
    }

    /// Bytes needed for `slots` slots: 2 bits each, "rounded up to the nearest byte".
    #[must_use]
    pub fn byte_len_for_slots(slots: usize) -> usize {
        slots.div_ceil(4)
    }

    /// Set the two bits of `slot` in `buf`, leaving the other bits alone.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` is too short to hold `slot`.
    pub fn set(buf: &mut [u8], slot: usize, present: bool, changed: bool) -> Result<(), Error> {
        let needed = Self::byte_len_for_slots(slot.saturating_add(1));
        let Some(byte) = buf.get_mut(slot / 4) else {
            return Err(Error::BufferTooSmall { needed });
        };
        let shift = 2 * (slot % 4);
        *byte &= !(0b11 << shift);
        *byte |= (u8::from(present) | (u8::from(changed) << 1)) << shift;
        Ok(())
    }
}

/// An Interrupt-IN message.
///
/// Source: CCID 1.1 §6.3, Table 6.3-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupt<'a> {
    /// `RDR_to_PC_NotifySlotChange`, 50h, CCID 1.1 §6.3.1: `bMessageType` then
    /// `bmSlotICCState`.
    NotifySlotChange(SlotChanges<'a>),
    /// `RDR_to_PC_HardwareError`, 51h, CCID 1.1 §6.3.2: 4 bytes, `bMessageType`, `bSlot`,
    /// `bSeq`, `bHardwareErrorCode`.
    HardwareError {
        /// `bSlot`, offset 1.
        slot: u8,
        /// `bSeq`, offset 2: the sequence number of the Bulk-OUT command when the error
        /// occurred; undefined if no command was outstanding.
        seq: u8,
        /// `bHardwareErrorCode`, offset 3.
        code: HardwareErrorCode,
    },
}

/// Length of `RDR_to_PC_HardwareError`.
const HARDWARE_ERROR_LEN: usize = 4;

impl<'a> Interrupt<'a> {
    /// Parse one Interrupt-IN message. The message length is the length of `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for an empty buffer, a `NotifySlotChange` without a state byte or
    /// a short `HardwareError`; [`Error::TrailingBytes`] for a `HardwareError` longer than 4
    /// bytes; [`Error::WrongDirection`] for a Bulk type; [`Error::UnknownMessageType`]
    /// otherwise.
    pub fn parse(buf: &'a [u8]) -> Result<Interrupt<'a>, Error> {
        let Some(&t) = buf.first() else {
            return Err(Error::Truncated { needed: 1, have: 0 });
        };
        match t {
            mt::RDR_TO_PC_NOTIFY_SLOT_CHANGE => {
                if buf.len() < 2 {
                    return Err(Error::Truncated {
                        needed: 2,
                        have: buf.len(),
                    });
                }
                Ok(Interrupt::NotifySlotChange(SlotChanges(&buf[1..])))
            }
            mt::RDR_TO_PC_HARDWARE_ERROR => {
                if buf.len() < HARDWARE_ERROR_LEN {
                    return Err(Error::Truncated {
                        needed: HARDWARE_ERROR_LEN,
                        have: buf.len(),
                    });
                }
                if buf.len() > HARDWARE_ERROR_LEN {
                    return Err(Error::TrailingBytes {
                        extra: buf.len() - HARDWARE_ERROR_LEN,
                    });
                }
                Ok(Interrupt::HardwareError {
                    slot: buf[1],
                    seq: buf[2],
                    code: HardwareErrorCode(buf[3]),
                })
            }
            other => match crate::proto::header::direction(other) {
                Some(_) => Err(Error::WrongDirection(other)),
                None => Err(Error::UnknownMessageType(other)),
            },
        }
    }

    /// Number of bytes [`Interrupt::encode_into`] writes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Interrupt::NotifySlotChange(s) => 1 + s.0.len(),
            Interrupt::HardwareError { .. } => HARDWARE_ERROR_LEN,
        }
    }

    /// Encode into `buf` and return the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` is shorter than [`Interrupt::encoded_len`].
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let total = self.encoded_len();
        if buf.len() < total {
            return Err(Error::BufferTooSmall { needed: total });
        }
        match self {
            Interrupt::NotifySlotChange(s) => {
                buf[0] = mt::RDR_TO_PC_NOTIFY_SLOT_CHANGE;
                buf[1..total].copy_from_slice(s.0);
            }
            Interrupt::HardwareError { slot, seq, code } => {
                buf[..total].copy_from_slice(&[mt::RDR_TO_PC_HARDWARE_ERROR, *slot, *seq, code.0]);
            }
        }
        Ok(total)
    }
}
