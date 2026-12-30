//! `bStatus` and `bError`, the slot status and slot error registers of every Bulk-IN message.

/// bError value for "slot does not exist": the offset (5) of `bSlot` in the command.
///
/// Source: CCID 1.1 §6.2.7, "the Slot Error register shall be set to '5' (index of bSlot
/// field)".
pub const SLOT_DOES_NOT_EXIST_INDEX: u8 = 5;

/// `bmICCStatus`, bits 1..0 of `bStatus`.
///
/// Source: CCID 1.1 §6.2.6, Table 6.2-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IccStatus {
    /// 0: an ICC is present and active (power on and stable, RST inactive).
    PresentActive,
    /// 1: an ICC is present and inactive.
    PresentInactive,
    /// 2: no ICC is present.
    NoIcc,
    /// 3: reserved for future use.
    Rfu,
}

/// `bmCommandStatus`, bits 7..6 of `bStatus`.
///
/// Source: CCID 1.1 §6.2.6, Table 6.2-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    /// 0: processed without error.
    Ok,
    /// 1: failed, the error code is in `bError`.
    Failed,
    /// 2: time extension requested, `bError` holds the multiplier of BWT (T=1) or WWT (T=0).
    TimeExtension,
    /// 3: reserved for future use.
    Rfu,
}

/// `bStatus`, the Slot Status register.
///
/// A newtype over the raw byte so that round trips are lossless, including the reserved
/// bits 5..2. Source: CCID 1.1 §6.2.6, Table 6.2-3: bits 1..0 `bmICCStatus`, bits 5..2
/// `bmRFU`, bits 7..6 `bmCommandStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotStatus(pub u8);

impl SlotStatus {
    /// Build a status byte with zero reserved bits.
    #[must_use]
    pub fn new(icc: IccStatus, cmd: CommandStatus) -> SlotStatus {
        let i = match icc {
            IccStatus::PresentActive => 0,
            IccStatus::PresentInactive => 1,
            IccStatus::NoIcc => 2,
            IccStatus::Rfu => 3,
        };
        let c = match cmd {
            CommandStatus::Ok => 0,
            CommandStatus::Failed => 1,
            CommandStatus::TimeExtension => 2,
            CommandStatus::Rfu => 3,
        };
        SlotStatus(i | (c << 6))
    }

    /// `bmICCStatus`, bits 1..0.
    #[must_use]
    pub fn icc_status(self) -> IccStatus {
        match self.0 & 0x03 {
            0 => IccStatus::PresentActive,
            1 => IccStatus::PresentInactive,
            2 => IccStatus::NoIcc,
            _ => IccStatus::Rfu,
        }
    }

    /// `bmRFU`, bits 5..2, shifted down.
    #[must_use]
    pub fn rfu_bits(self) -> u8 {
        (self.0 >> 2) & 0x0F
    }

    /// `bmCommandStatus`, bits 7..6.
    #[must_use]
    pub fn command_status(self) -> CommandStatus {
        match self.0 >> 6 {
            0 => CommandStatus::Ok,
            1 => CommandStatus::Failed,
            2 => CommandStatus::TimeExtension,
            _ => CommandStatus::Rfu,
        }
    }
}

/// The meaning of a `bError` value when `bmCommandStatus` is 1 (failed).
///
/// Source: CCID 1.1 §6.2.6, Table 6.2-2. The byte values were re-derived from the PDF
/// (`pdftotext -raw`) because the layout extraction of that table is garbled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// -1, `FFh` `CMD_ABORTED`: host aborted the current activity.
    CmdAborted,
    /// -2, `FEh` `ICC_MUTE`: the CCID timed out while talking to the ICC.
    IccMute,
    /// -3, `FDh` `XFR_PARITY_ERROR`.
    XfrParityError,
    /// -4, `FCh` `XFR_OVERRUN`.
    XfrOverrun,
    /// -5, `FBh` `HW_ERROR`: an all inclusive hardware error.
    HwError,
    /// -8, `F8h` `BAD_ATR_TS`.
    BadAtrTs,
    /// -9, `F7h` `BAD_ATR_TCK`.
    BadAtrTck,
    /// -10, `F6h` `ICC_PROTOCOL_NOT_SUPPORTED`.
    IccProtocolNotSupported,
    /// -11, `F5h` `ICC_CLASS_NOT_SUPPORTED`.
    IccClassNotSupported,
    /// -12, `F4h` `PROCEDURE_BYTE_CONFLICT`.
    ProcedureByteConflict,
    /// -13, `F3h` `DEACTIVATED_PROTOCOL`.
    DeactivatedProtocol,
    /// -14, `F2h` `BUSY_WITH_AUTO_SEQUENCE`: an automatic sequence is ongoing.
    BusyWithAutoSequence,
    /// -16, `F0h` `PIN_TIMEOUT`.
    PinTimeout,
    /// -17, `EFh` `PIN_CANCELLED`.
    PinCancelled,
    /// -32, `E0h` `CMD_SLOT_BUSY`: a second command was sent to a busy slot.
    CmdSlotBusy,
    /// -64 to -127, `C0h` down to 81h: user defined.
    UserDefined(u8),
    /// 80h and the values "filling the gaps": `F9h`, `FAh`, `F1h`, `EEh`..`E1h`, `DFh`..`C1h`. The gap
    /// list is derived by arithmetic from Table 6.2-2, which names only "80h and those
    /// filling the gaps".
    Reserved(u8),
    /// 01h..=7Fh: byte offset of the first unsupported or incorrect parameter in the command.
    BadParameterIndex(u8),
    /// 00h: command not supported (offset 0 is `bMessageType`).
    CommandNotSupported,
}

/// `bError`, the Slot Error register.
///
/// A newtype over the raw byte so that every one of the 256 values round trips. Source:
/// CCID 1.1 §6.2.6, Table 6.2-2 and §6.2.7. The byte is only an error code when
/// `bmCommandStatus` is 1; see [`outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotError(pub u8);

impl SlotError {
    /// Interpret the byte as a Table 6.2-2 error code.
    #[must_use]
    pub fn kind(self) -> ErrorKind {
        match self.0 {
            0x00 => ErrorKind::CommandNotSupported,
            0x01..=0x7F => ErrorKind::BadParameterIndex(self.0),
            0x81..=0xC0 => ErrorKind::UserDefined(self.0),
            0xE0 => ErrorKind::CmdSlotBusy,
            0xEF => ErrorKind::PinCancelled,
            0xF0 => ErrorKind::PinTimeout,
            0xF2 => ErrorKind::BusyWithAutoSequence,
            0xF3 => ErrorKind::DeactivatedProtocol,
            0xF4 => ErrorKind::ProcedureByteConflict,
            0xF5 => ErrorKind::IccClassNotSupported,
            0xF6 => ErrorKind::IccProtocolNotSupported,
            0xF7 => ErrorKind::BadAtrTck,
            0xF8 => ErrorKind::BadAtrTs,
            0xFB => ErrorKind::HwError,
            0xFC => ErrorKind::XfrOverrun,
            0xFD => ErrorKind::XfrParityError,
            0xFE => ErrorKind::IccMute,
            0xFF => ErrorKind::CmdAborted,
            other => ErrorKind::Reserved(other),
        }
    }

    /// The byte for an [`ErrorKind`]. Inverse of [`SlotError::kind`].
    #[must_use]
    pub fn from_kind(kind: ErrorKind) -> SlotError {
        SlotError(match kind {
            ErrorKind::CmdAborted => 0xFF,
            ErrorKind::IccMute => 0xFE,
            ErrorKind::XfrParityError => 0xFD,
            ErrorKind::XfrOverrun => 0xFC,
            ErrorKind::HwError => 0xFB,
            ErrorKind::BadAtrTs => 0xF8,
            ErrorKind::BadAtrTck => 0xF7,
            ErrorKind::IccProtocolNotSupported => 0xF6,
            ErrorKind::IccClassNotSupported => 0xF5,
            ErrorKind::ProcedureByteConflict => 0xF4,
            ErrorKind::DeactivatedProtocol => 0xF3,
            ErrorKind::BusyWithAutoSequence => 0xF2,
            ErrorKind::PinTimeout => 0xF0,
            ErrorKind::PinCancelled => 0xEF,
            ErrorKind::CmdSlotBusy => 0xE0,
            ErrorKind::UserDefined(b)
            | ErrorKind::Reserved(b)
            | ErrorKind::BadParameterIndex(b) => b,
            ErrorKind::CommandNotSupported => 0x00,
        })
    }
}

/// `bStatus` and `bError` interpreted together.
///
/// Source: CCID 1.1 §6.2.6: `bError` is RFU when `bmCommandStatus` is 0 or 3, an error code
/// when 1, and a BWT/WWT multiplier when 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `bmCommandStatus` 0: processed without error; `bError` is RFU.
    Ok,
    /// `bmCommandStatus` 1: failed with this error.
    Failed(ErrorKind),
    /// `bmCommandStatus` 2: the CCID asks for more time; `multiplier` is `bError`.
    TimeExtension {
        /// Multiplier of BWT (T=1) or WWT (T=0).
        multiplier: u8,
    },
    /// `bmCommandStatus` 3: reserved value.
    RfuStatus,
}

/// Interpret a status/error byte pair.
#[must_use]
pub fn outcome(status: SlotStatus, error: SlotError) -> Outcome {
    match status.command_status() {
        CommandStatus::Ok => Outcome::Ok,
        CommandStatus::Failed => Outcome::Failed(error.kind()),
        CommandStatus::TimeExtension => Outcome::TimeExtension {
            multiplier: error.0,
        },
        CommandStatus::Rfu => Outcome::RfuStatus,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // from the spec: Table 6.2-2 decimal/binary columns, re-derived from the PDF with -raw.
    #[test]
    fn error_codes_match_table_6_2_2() {
        let table: [(i8, u8, ErrorKind); 15] = [
            (-1, 0xFF, ErrorKind::CmdAborted),
            (-2, 0xFE, ErrorKind::IccMute),
            (-3, 0xFD, ErrorKind::XfrParityError),
            (-4, 0xFC, ErrorKind::XfrOverrun),
            (-5, 0xFB, ErrorKind::HwError),
            (-8, 0xF8, ErrorKind::BadAtrTs),
            (-9, 0xF7, ErrorKind::BadAtrTck),
            (-10, 0xF6, ErrorKind::IccProtocolNotSupported),
            (-11, 0xF5, ErrorKind::IccClassNotSupported),
            (-12, 0xF4, ErrorKind::ProcedureByteConflict),
            (-13, 0xF3, ErrorKind::DeactivatedProtocol),
            (-14, 0xF2, ErrorKind::BusyWithAutoSequence),
            (-16, 0xF0, ErrorKind::PinTimeout),
            (-17, 0xEF, ErrorKind::PinCancelled),
            (-32, 0xE0, ErrorKind::CmdSlotBusy),
        ];
        for (dec, byte, kind) in table {
            // The decimal column is the two's complement of the binary column.
            assert_eq!(dec.to_le_bytes()[0], byte);
            assert_eq!(SlotError(byte).kind(), kind);
            assert_eq!(SlotError::from_kind(kind), SlotError(byte));
        }
    }
}
