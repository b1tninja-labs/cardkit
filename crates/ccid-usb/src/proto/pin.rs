//! The `abData` of `PC_to_RDR_Secure`: PIN verification and modification.
//!
//! Source: CCID 1.1 §6.1.11.1 to §6.1.11.9. Open questions in the specification are kept out
//! of the typed part and carried as raw bytes (see the crate `ROADMAP.md`):
//!
//! * A6: the PIN Modification structure has a variable layout after `wLangId`, and the
//!   tables disagree about it. [`PinModify`] types offsets 11..=23 and carries the rest in
//!   [`PinModify::tail`]; [`PinModify::tail_layout`] applies one stated reading.
//! * A7: the byte order of `wPINMaxExtraDigit` is not stated explicitly. It is carried as the
//!   two wire bytes.
//! * A21: what `bPINOperation` 05h carries is not stated. It is carried as raw bytes.

use crate::proto::error::Error;
use crate::proto::header::HEADER_LEN;

/// `wLevelParameter` values for which `abData` starts with an `abPINOperationDataStructure`.
const OPERATION_LEVELS: [u16; 2] = [0x0000, 0x0001];

/// `bmFormatString`, the PIN format options.
///
/// Source: CCID 1.1 §6.1.11.4. b7 unit (0 bits, 1 bytes), b6-3 PIN position in that unit
/// (relative to the first data after Lc), b2 justification (0 left, 1 right), b1-0 format
/// type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinFormat(pub u8);

/// The PIN format type, bits 1-0 of `bmFormatString`.
///
/// Source: CCID 1.1 §6.1.11.4. "Binary means that one digit is coded on one byte, while for
/// BCD 2 digits would be coded on 1 byte."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinFormatType {
    /// 00: binary.
    Binary,
    /// 01: BCD.
    Bcd,
    /// 10: ASCII.
    Ascii,
    /// 11: not defined by the specification.
    Undefined,
}

impl PinFormat {
    /// Bit 7: `true` if the system unit is the byte, `false` if it is the bit.
    #[must_use]
    pub fn unit_is_bytes(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// Bits 6-3: PIN position in the APDU after formatting, in system units (0..=15).
    #[must_use]
    pub fn position(self) -> u8 {
        (self.0 >> 3) & 0x0F
    }

    /// Bit 2: `true` for right justification.
    #[must_use]
    pub fn right_justified(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Bits 1-0: the PIN format type.
    #[must_use]
    pub fn format_type(self) -> PinFormatType {
        match self.0 & 0x03 {
            0 => PinFormatType::Binary,
            1 => PinFormatType::Bcd,
            2 => PinFormatType::Ascii,
            _ => PinFormatType::Undefined,
        }
    }
}

/// `bmPINBlockString`.
///
/// Source: CCID 1.1 §6.1.11.5. b7-4 size in bits of the PIN length inserted in the APDU
/// (0: not inserted), b3-0 PIN block size in bytes after justification and formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinBlock(pub u8);

impl PinBlock {
    /// Bits 7-4: size in bits of the PIN length field (0: the length is not inserted).
    #[must_use]
    pub fn length_size_bits(self) -> u8 {
        self.0 >> 4
    }

    /// Bits 3-0: PIN block size in bytes.
    #[must_use]
    pub fn block_bytes(self) -> u8 {
        self.0 & 0x0F
    }
}

/// `bmPINLengthFormat`.
///
/// Source: CCID 1.1 §6.1.11.6. b7-5 RFU, b4 unit (0 bits, 1 bytes), b3-0 position of the PIN
/// length in the APDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinLengthFormat(pub u8);

impl PinLengthFormat {
    /// Bit 4: `true` if the system unit is the byte.
    #[must_use]
    pub fn unit_is_bytes(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Bits 3-0: position of the PIN length in the APDU, in system units.
    #[must_use]
    pub fn position(self) -> u8 {
        self.0 & 0x0F
    }
}

/// `bEntryValidationCondition`, a bitwise OR.
///
/// Source: CCID 1.1 §6.1.11.2 and §6.1.11.7: 01h max size reached, 02h validation key
/// pressed, 04h timeout occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryValidation(pub u8);

impl EntryValidation {
    /// 01h: validation when the maximum size is reached.
    pub const MAX_SIZE_REACHED: u8 = 0x01;
    /// 02h: validation when the validation key is pressed.
    pub const VALIDATION_KEY: u8 = 0x02;
    /// 04h: validation when a timeout occurs.
    pub const TIMEOUT: u8 = 0x04;

    /// Whether every bit of `mask` is set.
    #[must_use]
    pub fn contains(self, mask: u8) -> bool {
        self.0 & mask == mask
    }
}

/// The minimum and maximum PIN size in digits, read from `wPINMaxExtraDigit`.
///
/// Source: CCID 1.1 §6.1.11.2 and §6.1.11.7 print the value as "`XXYYh`", XX the minimum and
/// YY the maximum PIN size in digits, and §1.3 stores fields larger than a byte in little
/// endian. Applying the second to the first puts YY (maximum) at the lower offset and XX
/// (minimum) at the higher one. **This is an interpretation**: the specification does not say
/// so for this field (ambiguity A7), and it has not been checked against a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinDigitLimits {
    /// XX, the minimum PIN size in digits.
    pub min: u8,
    /// YY, the maximum PIN size in digits.
    pub max: u8,
}

/// Read the two wire bytes of `wPINMaxExtraDigit` as [`PinDigitLimits`] (interpretation A7).
#[must_use]
pub fn pin_digit_limits(wire: [u8; 2]) -> PinDigitLimits {
    PinDigitLimits {
        min: wire[1],
        max: wire[0],
    }
}

/// `bConfirmPIN` of the PIN Modification structure.
///
/// Source: CCID 1.1 §6.1.11.7. b0 1: confirmation requested (the new PIN is entered twice);
/// b1 1: entry of the current PIN requested, 0: none and `bInsertionOffsetOld` "mustn't be
/// taken into account"; b2-b7 RFU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmPin(pub u8);

impl ConfirmPin {
    /// Bit 0: confirmation of the new PIN requested.
    #[must_use]
    pub fn confirmation_requested(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Bit 1: entry of the current PIN requested.
    #[must_use]
    pub fn current_pin_requested(self) -> bool {
        self.0 & 0x02 != 0
    }
}

/// PIN Verification Data Structure, 14 bytes of fixed fields then the APDU.
///
/// Source: CCID 1.1 §6.1.11.2. Offsets are from the start of the message: `bTimeOut` 11,
/// `bmFormatString` 12, `bmPINBlockString` 13, `bmPINLengthFormat` 14, `wPINMaxExtraDigit`
/// 15, `bEntryValidationCondition` 17, `bNumberMessage` 18, `wLangId` 19, `bMsgIndex` 21,
/// `bTeoPrologue` 22, `abPINApdu` 25.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinVerify<'a> {
    /// `bTimeOut`: seconds, 00h for the CCID default.
    pub timeout_s: u8,
    /// `bmFormatString`.
    pub format: PinFormat,
    /// `bmPINBlockString`.
    pub block: PinBlock,
    /// `bmPINLengthFormat`.
    pub length_format: PinLengthFormat,
    /// `wPINMaxExtraDigit` as the two bytes on the wire (offset 15, then 16). The
    /// specification says "`XXYYh`, XX minimum, YY maximum" without stating the byte order
    /// (ambiguity A7), so no minimum or maximum is extracted.
    pub pin_max_extra_digit: [u8; 2],
    /// `bEntryValidationCondition`.
    pub entry_validation: EntryValidation,
    /// `bNumberMessage`: 00h none, 01h one message, `FFh` the CCID default.
    pub number_message: u8,
    /// `wLangId`: USB language ID.
    pub lang_id: u16,
    /// `bMsgIndex`: index in the reader message table (should be 00h).
    pub msg_index: u8,
    /// `bTeoPrologue`: T=1 I-block prologue field, significant only for T=1.
    pub teo_prologue: [u8; 3],
    /// `abPINApdu`: the APDU the PIN is merged into.
    pub apdu: &'a [u8],
}

/// Fixed part of the PIN Verification structure in bytes (offsets 11..=24).
const VERIFY_FIXED: usize = 14;
/// Fixed part of the PIN Modification structure in bytes (offsets 11..=23).
const MODIFY_FIXED: usize = 13;

/// PIN Modification Data Structure: 13 typed bytes and an opaque tail.
///
/// Source: CCID 1.1 §6.1.11.7. Offsets from the start of the message: `bTimeOut` 11,
/// `bmFormatString` 12, `bmPINBlockString` 13, `bmPINLengthFormat` 14,
/// `bInsertionOffsetOld` 15, `bInsertionOffsetNew` 16, `wPINMaxExtraDigit` 17,
/// `bConfirmPIN` 19, `bEntryValidationCondition` 20, `bNumberMessage` 21, `wLangId` 22.
///
/// What follows (up to three `bMsgIndex` bytes, `bTeoPrologue`, `abPINApdu`) has a variable
/// layout that the specification does not pin down (ambiguity A6), so it stays in
/// [`PinModify::tail`] as raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinModify<'a> {
    /// `bTimeOut`: seconds, 00h for the CCID default.
    pub timeout_s: u8,
    /// `bmFormatString`.
    pub format: PinFormat,
    /// `bmPINBlockString`.
    pub block: PinBlock,
    /// `bmPINLengthFormat`.
    pub length_format: PinLengthFormat,
    /// `bInsertionOffsetOld`: position of the current PIN, in bytes.
    pub insertion_offset_old: u8,
    /// `bInsertionOffsetNew`: position of the new PIN, in bytes.
    pub insertion_offset_new: u8,
    /// `wPINMaxExtraDigit` as the two wire bytes (ambiguity A7), see
    /// [`PinVerify::pin_max_extra_digit`].
    pub pin_max_extra_digit: [u8; 2],
    /// `bConfirmPIN`.
    pub confirm: ConfirmPin,
    /// `bEntryValidationCondition`.
    pub entry_validation: EntryValidation,
    /// `bNumberMessage`: 00h none, 01h..=03h that many `bMsgIndex` bytes, `FFh` default.
    pub number_message: u8,
    /// `wLangId`: USB language ID.
    pub lang_id: u16,
    /// Everything from message offset 24 on, raw: `bMsgIndex1..3`, `bTeoPrologue`,
    /// `abPINApdu`.
    pub tail: &'a [u8],
}

/// The split of [`PinModify::tail`] under one reading of §6.1.11.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifyTail<'a> {
    /// `bMsgIndex1..` as many as `bNumberMessage` says (1 to 3).
    pub msg_indices: &'a [u8],
    /// `bTeoPrologue`.
    pub teo_prologue: [u8; 3],
    /// `abPINApdu`.
    pub apdu: &'a [u8],
}

impl<'a> PinModify<'a> {
    /// Split the tail assuming that `bNumberMessage` 01h, 02h or 03h means that many
    /// `bMsgIndex` bytes, followed by the 3 byte `bTeoPrologue` (at offset 25, 26 or 27 as
    /// the table says) and then the APDU (at 28, 29 or 30).
    ///
    /// This is a reading, not a fact (ambiguity A6): the specification gives no offset for
    /// `bNumberMessage` 00h or `FFh` and its tables disagree on which `bConfirmPIN` goes with
    /// which count. Returns `None` for those values and when the tail is too short.
    #[must_use]
    pub fn tail_layout(&self) -> Option<ModifyTail<'a>> {
        let n = match self.number_message {
            n @ 1..=3 => usize::from(n),
            _ => return None,
        };
        if self.tail.len() < n + 3 {
            return None;
        }
        Some(ModifyTail {
            msg_indices: &self.tail[..n],
            teo_prologue: [self.tail[n], self.tail[n + 1], self.tail[n + 2]],
            apdu: &self.tail[n + 3..],
        })
    }
}

/// INS of VERIFY, which CCID 1.1 §6.1.11.7 allows in `abPINApdu`.
pub const INS_VERIFY: u8 = 0x20;
/// INS of the PIN change/unblock command, which CCID 1.1 §6.1.11.7 allows in `abPINApdu`.
pub const INS_CHANGE_UNBLOCK: u8 = 0x24;

/// Why [`check_pin_apdu_ins`] refused an `abPINApdu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinApduError {
    /// The APDU has no INS byte.
    TooShort {
        /// Length of the APDU.
        have: usize,
    },
    /// INS is neither 20h nor 24h.
    InsNotAllowed(u8),
}

/// Check the INS (second byte) of an `abPINApdu`.
///
/// Source: CCID 1.1 §6.1.11.7: the CCID should reject any INS other than 20h (Verify) or 24h
/// (PIN change/unblock) in `PC_to_RDR_Secure`. This is optional and device side; no parser
/// calls it. The specification names no `bError` for the rejection, and does not tie either
/// value to one of the two PIN operations, so neither does this.
///
/// # Errors
///
/// [`PinApduError`].
pub fn check_pin_apdu_ins(apdu: &[u8]) -> Result<(), PinApduError> {
    match apdu.get(1) {
        None => Err(PinApduError::TooShort { have: apdu.len() }),
        Some(&(INS_VERIFY | INS_CHANGE_UNBLOCK)) => Ok(()),
        Some(&other) => Err(PinApduError::InsNotAllowed(other)),
    }
}

/// The `abPINOperationDataStructure`: `bPINOperation` and what follows it.
///
/// Source: CCID 1.1 §6.1.11.1. `dwLength` of the `Secure` message is 1 plus the size of the
/// structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOperation<'a> {
    /// 00h: PIN verification, §6.1.11.2.
    Verify(PinVerify<'a>),
    /// 01h: PIN modification, §6.1.11.7.
    Modify(PinModify<'a>),
    /// 02h: transfer PIN from the secure CCID buffer. The structure is empty.
    TransferPin,
    /// 03h: wait for the ICC response. The structure is empty.
    WaitIccResponse,
    /// 04h: cancel the PIN function. The structure is empty.
    Cancel,
    /// 05h: re-send the last I-block (T=1 only). The specification does not say what, if
    /// anything, follows (ambiguity A21), so the bytes after `bPINOperation` are carried raw.
    ResendLastIBlock {
        /// Bytes after `bPINOperation`, normally empty.
        rest: &'a [u8],
    },
    /// 06h: send the next part of the APDU (T=1 only). The structure is the 3 byte
    /// `bTeoPrologue` (§6.1.11.8).
    SendNextPart {
        /// `bTeoPrologue`.
        teo_prologue: [u8; 3],
    },
}

/// Message offset of `bPINOperation`, for error reporting.
const OP_OFFSET: usize = HEADER_LEN;

impl<'a> PinOperation<'a> {
    /// Parse an `abPINOperationDataStructure` from the whole `abData` of a `Secure` message.
    ///
    /// # Errors
    ///
    /// [`Error::PinStructureTruncated`] when `data` is shorter than the structure,
    /// [`Error::TrailingBytes`] when an empty or fixed size structure is followed by more
    /// bytes, [`Error::BadFieldValue`] when `bPINOperation` is above 06h.
    pub fn parse(data: &'a [u8]) -> Result<PinOperation<'a>, Error> {
        let Some((&op, rest)) = data.split_first() else {
            return Err(Error::PinStructureTruncated { needed: 1, have: 0 });
        };
        let need = |n: usize| {
            if data.len() < n {
                Err(Error::PinStructureTruncated {
                    needed: n,
                    have: data.len(),
                })
            } else {
                Ok(())
            }
        };
        match op {
            0x00 => {
                need(1 + VERIFY_FIXED)?;
                Ok(PinOperation::Verify(PinVerify {
                    timeout_s: rest[0],
                    format: PinFormat(rest[1]),
                    block: PinBlock(rest[2]),
                    length_format: PinLengthFormat(rest[3]),
                    pin_max_extra_digit: [rest[4], rest[5]],
                    entry_validation: EntryValidation(rest[6]),
                    number_message: rest[7],
                    lang_id: u16::from_le_bytes([rest[8], rest[9]]),
                    msg_index: rest[10],
                    teo_prologue: [rest[11], rest[12], rest[13]],
                    apdu: &rest[VERIFY_FIXED..],
                }))
            }
            0x01 => {
                need(1 + MODIFY_FIXED)?;
                Ok(PinOperation::Modify(PinModify {
                    timeout_s: rest[0],
                    format: PinFormat(rest[1]),
                    block: PinBlock(rest[2]),
                    length_format: PinLengthFormat(rest[3]),
                    insertion_offset_old: rest[4],
                    insertion_offset_new: rest[5],
                    pin_max_extra_digit: [rest[6], rest[7]],
                    confirm: ConfirmPin(rest[8]),
                    entry_validation: EntryValidation(rest[9]),
                    number_message: rest[10],
                    lang_id: u16::from_le_bytes([rest[11], rest[12]]),
                    tail: &rest[MODIFY_FIXED..],
                }))
            }
            0x02..=0x04 => {
                if !rest.is_empty() {
                    return Err(Error::TrailingBytes { extra: rest.len() });
                }
                Ok(match op {
                    0x02 => PinOperation::TransferPin,
                    0x03 => PinOperation::WaitIccResponse,
                    _ => PinOperation::Cancel,
                })
            }
            0x05 => Ok(PinOperation::ResendLastIBlock { rest }),
            0x06 => {
                need(4)?;
                if rest.len() > 3 {
                    return Err(Error::TrailingBytes {
                        extra: rest.len() - 3,
                    });
                }
                Ok(PinOperation::SendNextPart {
                    teo_prologue: [rest[0], rest[1], rest[2]],
                })
            }
            other => Err(Error::BadFieldValue {
                field: "bPINOperation",
                offset: OP_OFFSET,
                value: u32::from(other),
            }),
        }
    }

    /// [`check_pin_apdu_ins`] on the APDU this operation carries.
    ///
    /// `None` when there is no APDU to check: the operations other than 00h and 01h, and a
    /// modification whose [`PinModify::tail_layout`] is `None` (ambiguity A6).
    #[must_use]
    pub fn check_ins(&self) -> Option<Result<(), PinApduError>> {
        let apdu = match self {
            PinOperation::Verify(v) => v.apdu,
            PinOperation::Modify(m) => m.tail_layout()?.apdu,
            _ => return None,
        };
        Some(check_pin_apdu_ins(apdu))
    }

    /// The `bPINOperation` byte of this operation.
    #[must_use]
    pub fn operation(&self) -> u8 {
        match self {
            PinOperation::Verify(_) => 0x00,
            PinOperation::Modify(_) => 0x01,
            PinOperation::TransferPin => 0x02,
            PinOperation::WaitIccResponse => 0x03,
            PinOperation::Cancel => 0x04,
            PinOperation::ResendLastIBlock { .. } => 0x05,
            PinOperation::SendNextPart { .. } => 0x06,
        }
    }

    /// Number of bytes [`PinOperation::encode_into`] writes: the `abData` length of the
    /// `Secure` message.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        1 + match self {
            PinOperation::Verify(v) => VERIFY_FIXED + v.apdu.len(),
            PinOperation::Modify(m) => MODIFY_FIXED + m.tail.len(),
            PinOperation::TransferPin | PinOperation::WaitIccResponse | PinOperation::Cancel => 0,
            PinOperation::ResendLastIBlock { rest } => rest.len(),
            PinOperation::SendNextPart { .. } => 3,
        }
    }

    /// Encode as the `abData` of a `Secure` message and return the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` is shorter than [`PinOperation::encoded_len`].
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let total = self.encoded_len();
        if buf.len() < total {
            return Err(Error::BufferTooSmall { needed: total });
        }
        buf[0] = self.operation();
        let out = &mut buf[1..total];
        match self {
            PinOperation::Verify(v) => {
                out[..VERIFY_FIXED].copy_from_slice(&[
                    v.timeout_s,
                    v.format.0,
                    v.block.0,
                    v.length_format.0,
                    v.pin_max_extra_digit[0],
                    v.pin_max_extra_digit[1],
                    v.entry_validation.0,
                    v.number_message,
                    v.lang_id.to_le_bytes()[0],
                    v.lang_id.to_le_bytes()[1],
                    v.msg_index,
                    v.teo_prologue[0],
                    v.teo_prologue[1],
                    v.teo_prologue[2],
                ]);
                out[VERIFY_FIXED..].copy_from_slice(v.apdu);
            }
            PinOperation::Modify(m) => {
                out[..MODIFY_FIXED].copy_from_slice(&[
                    m.timeout_s,
                    m.format.0,
                    m.block.0,
                    m.length_format.0,
                    m.insertion_offset_old,
                    m.insertion_offset_new,
                    m.pin_max_extra_digit[0],
                    m.pin_max_extra_digit[1],
                    m.confirm.0,
                    m.entry_validation.0,
                    m.number_message,
                    m.lang_id.to_le_bytes()[0],
                    m.lang_id.to_le_bytes()[1],
                ]);
                out[MODIFY_FIXED..].copy_from_slice(m.tail);
            }
            PinOperation::ResendLastIBlock { rest } => out.copy_from_slice(rest),
            PinOperation::SendNextPart { teo_prologue } => out.copy_from_slice(teo_prologue),
            PinOperation::TransferPin | PinOperation::WaitIccResponse | PinOperation::Cancel => {}
        }
        Ok(total)
    }
}

/// The typed view of the `abData` of a `Secure` message.
///
/// Source: CCID 1.1 §6.1.11: "When wLevelParameters is 0000h or 0001h abData =
/// abPINOperationDataStructure", otherwise `abData` "is the continuation of the previously
/// sent `PC_to_RDR_Secure`". Returns `Ok(None)` for a continuation.
///
/// With `wLevelParameter` 0001h the structure itself may be cut short by the chaining, in
/// which case this returns [`Error::PinStructureTruncated`]; the caller can then keep the
/// raw bytes and reassemble.
///
/// # Errors
///
/// As [`PinOperation::parse`].
pub fn pin_operation(level_parameter: u16, data: &[u8]) -> Result<Option<PinOperation<'_>>, Error> {
    if OPERATION_LEVELS.contains(&level_parameter) {
        PinOperation::parse(data).map(Some)
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // from the spec: bmFormatString of the section 8.2.2 example, 1 0001 0 10b.
    #[test]
    fn format_string_bits_from_8_2_2() {
        let f = PinFormat(0x8A);
        assert!(f.unit_is_bytes());
        assert_eq!(f.position(), 1);
        assert!(!f.right_justified());
        assert_eq!(f.format_type(), PinFormatType::Ascii);
    }

    // from the spec: bmPINBlockString 0100 0111b and bmPINLengthFormat 000 0 0100b (8.2.2).
    #[test]
    fn block_and_length_format_bits_from_8_2_2() {
        let b = PinBlock(0x47);
        assert_eq!((b.length_size_bits(), b.block_bytes()), (4, 7));
        let l = PinLengthFormat(0x04);
        assert!(!l.unit_is_bytes());
        assert_eq!(l.position(), 4);
        // constructed: b4 set means the unit is the byte
        assert!(PinLengthFormat(0x14).unit_is_bytes());
    }

    #[test]
    fn confirm_pin_bits() {
        // constructed: b0 confirmation, b1 current PIN.
        assert!(ConfirmPin(0x01).confirmation_requested());
        assert!(!ConfirmPin(0x01).current_pin_requested());
        assert!(ConfirmPin(0x02).current_pin_requested());
    }
}
