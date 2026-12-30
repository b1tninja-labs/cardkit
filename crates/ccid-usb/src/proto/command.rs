//! Bulk-OUT messages, `PC_to_RDR_*`.

use crate::proto::error::{Error, LengthRule};
use crate::proto::header::{
    Direction, Frame, HEADER_LEN, Header, Limits, Seq, Slot, check_fit, message_type as mt,
};
use crate::proto::params::ProtocolParameters;

/// `bPowerSelect` of `PC_to_RDR_IccPowerOn`.
///
/// Source: CCID 1.1 §6.1.1, offset 7. Values above 03h are not specified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSelect {
    /// 00h: automatic voltage selection.
    Automatic,
    /// 01h: 5.0 V.
    V5_0,
    /// 02h: 3.0 V.
    V3_0,
    /// 03h: 1.8 V.
    V1_8,
}

impl PowerSelect {
    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            PowerSelect::Automatic => 0,
            PowerSelect::V5_0 => 1,
            PowerSelect::V3_0 => 2,
            PowerSelect::V1_8 => 3,
        }
    }

    /// Decode a wire value, `None` above 03h.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<PowerSelect> {
        match v {
            0 => Some(PowerSelect::Automatic),
            1 => Some(PowerSelect::V5_0),
            2 => Some(PowerSelect::V3_0),
            3 => Some(PowerSelect::V1_8),
            _ => None,
        }
    }
}

/// `bClockCommand` of `PC_to_RDR_IccClock`.
///
/// Source: CCID 1.1 §6.1.9, offset 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockCommand {
    /// 00h: restart the clock.
    Restart,
    /// 01h: stop the clock in the state given by `bClockStop`.
    Stop,
}

impl ClockCommand {
    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            ClockCommand::Restart => 0,
            ClockCommand::Stop => 1,
        }
    }

    /// Decode a wire value, `None` above 01h.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<ClockCommand> {
        match v {
            0 => Some(ClockCommand::Restart),
            1 => Some(ClockCommand::Stop),
            _ => None,
        }
    }
}

/// `bmChanges` of `PC_to_RDR_T0APDU`.
///
/// Source: CCID 1.1 §6.1.10, offset 7: a bitwise OR; bit 0 marks `bClassGetResponse` as
/// significant, bit 1 marks `bClassEnvelope`, other bits are RFU. Kept as the raw byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T0ApduChanges(pub u8);

impl T0ApduChanges {
    /// Bit 0: `bClassGetResponse` is significant.
    pub const GET_RESPONSE: u8 = 0x01;
    /// Bit 1: `bClassEnvelope` is significant.
    pub const ENVELOPE: u8 = 0x02;

    /// Whether `bClassGetResponse` is significant.
    #[must_use]
    pub fn get_response(self) -> bool {
        self.0 & Self::GET_RESPONSE != 0
    }

    /// Whether `bClassEnvelope` is significant.
    #[must_use]
    pub fn envelope(self) -> bool {
        self.0 & Self::ENVELOPE != 0
    }
}

/// `bFunction` of `PC_to_RDR_Mechanical`.
///
/// Source: CCID 1.1 §6.1.12, offset 7. The value column prints "04h-05h" but the
/// description lists 01h-05h (ambiguity A4); all five are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MechanicalFunction {
    /// 01h: accept card (not covered by this release of the specification).
    AcceptCard,
    /// 02h: eject card (not covered).
    EjectCard,
    /// 03h: capture card (not covered).
    CaptureCard,
    /// 04h: lock card.
    LockCard,
    /// 05h: unlock card.
    UnlockCard,
}

impl MechanicalFunction {
    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            MechanicalFunction::AcceptCard => 1,
            MechanicalFunction::EjectCard => 2,
            MechanicalFunction::CaptureCard => 3,
            MechanicalFunction::LockCard => 4,
            MechanicalFunction::UnlockCard => 5,
        }
    }

    /// Decode a wire value, `None` outside 01h..=05h.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<MechanicalFunction> {
        match v {
            1 => Some(MechanicalFunction::AcceptCard),
            2 => Some(MechanicalFunction::EjectCard),
            3 => Some(MechanicalFunction::CaptureCard),
            4 => Some(MechanicalFunction::LockCard),
            5 => Some(MechanicalFunction::UnlockCard),
            _ => None,
        }
    }
}

/// The message specific part of a Bulk-OUT message.
///
/// Borrowed payloads point into the buffer that was parsed. The `Secure` payload is kept as
/// raw `abData`; use [`crate::proto::pin_operation`] for the typed view, because for
/// `wLevelParameter` 0001h and above the structure may be split over several messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandBody<'a> {
    /// `PC_to_RDR_IccPowerOn`, 62h, CCID 1.1 §6.1.1.
    IccPowerOn {
        /// `bPowerSelect`.
        power_select: PowerSelect,
    },
    /// `PC_to_RDR_IccPowerOff`, 63h, CCID 1.1 §6.1.2.
    IccPowerOff,
    /// `PC_to_RDR_GetSlotStatus`, 65h, CCID 1.1 §6.1.3.
    GetSlotStatus,
    /// `PC_to_RDR_XfrBlock`, 6Fh, CCID 1.1 §6.1.4.
    XfrBlock {
        /// `bBWI`: block waiting time multiplier.
        bwi: u8,
        /// `wLevelParameter`, meaning depends on the exchange level in `dwFeatures`.
        level_parameter: u16,
        /// `abData`.
        data: &'a [u8],
    },
    /// `PC_to_RDR_GetParameters`, 6Ch, CCID 1.1 §6.1.5.
    GetParameters,
    /// `PC_to_RDR_ResetParameters`, 6Dh, CCID 1.1 §6.1.6.
    ResetParameters,
    /// `PC_to_RDR_SetParameters`, 61h, CCID 1.1 §6.1.7.
    SetParameters(ProtocolParameters),
    /// `PC_to_RDR_Escape`, 6Bh, CCID 1.1 §6.1.8.
    Escape {
        /// `abData`: opaque, manufacturer defined.
        data: &'a [u8],
    },
    /// `PC_to_RDR_IccClock`, 6Eh, CCID 1.1 §6.1.9.
    IccClock {
        /// `bClockCommand`.
        command: ClockCommand,
    },
    /// `PC_to_RDR_T0APDU`, 6Ah, CCID 1.1 §6.1.10.
    T0Apdu {
        /// `bmChanges`.
        changes: T0ApduChanges,
        /// `bClassGetResponse`; `FFh` echoes the class byte of the APDU.
        class_get_response: u8,
        /// `bClassEnvelope`; `FFh` echoes the class byte of the APDU.
        class_envelope: u8,
    },
    /// `PC_to_RDR_Secure`, 69h, CCID 1.1 §6.1.11.
    Secure {
        /// `bBWI`.
        bwi: u8,
        /// `wLevelParameter`.
        level_parameter: u16,
        /// `abData`, raw.
        data: &'a [u8],
    },
    /// `PC_to_RDR_Mechanical`, 71h, CCID 1.1 §6.1.12.
    Mechanical {
        /// `bFunction`.
        function: MechanicalFunction,
    },
    /// `PC_to_RDR_Abort`, 72h, CCID 1.1 §6.1.13.
    Abort,
    /// `PC_to_RDR_SetDataRateAndClockFrequency`, 73h, CCID 1.1 §6.1.14.
    SetDataRateAndClockFrequency {
        /// `dwClockFrequency`, kHz.
        clock_khz: u32,
        /// `dwDataRate`, bits per second.
        data_rate_bps: u32,
    },
}

impl CommandBody<'_> {
    /// The `bMessageType` of this message.
    #[must_use]
    pub fn message_type(&self) -> u8 {
        match self {
            CommandBody::IccPowerOn { .. } => mt::PC_TO_RDR_ICC_POWER_ON,
            CommandBody::IccPowerOff => mt::PC_TO_RDR_ICC_POWER_OFF,
            CommandBody::GetSlotStatus => mt::PC_TO_RDR_GET_SLOT_STATUS,
            CommandBody::XfrBlock { .. } => mt::PC_TO_RDR_XFR_BLOCK,
            CommandBody::GetParameters => mt::PC_TO_RDR_GET_PARAMETERS,
            CommandBody::ResetParameters => mt::PC_TO_RDR_RESET_PARAMETERS,
            CommandBody::SetParameters(_) => mt::PC_TO_RDR_SET_PARAMETERS,
            CommandBody::Escape { .. } => mt::PC_TO_RDR_ESCAPE,
            CommandBody::IccClock { .. } => mt::PC_TO_RDR_ICC_CLOCK,
            CommandBody::T0Apdu { .. } => mt::PC_TO_RDR_T0_APDU,
            CommandBody::Secure { .. } => mt::PC_TO_RDR_SECURE,
            CommandBody::Mechanical { .. } => mt::PC_TO_RDR_MECHANICAL,
            CommandBody::Abort => mt::PC_TO_RDR_ABORT,
            CommandBody::SetDataRateAndClockFrequency { .. } => {
                mt::PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQUENCY
            }
        }
    }

    /// The `bMessageType` of the Bulk-IN message that answers this command.
    ///
    /// Source: CCID 1.1 Table 6.1-1, column "Response".
    #[must_use]
    pub fn response_type(&self) -> u8 {
        match self {
            CommandBody::IccPowerOn { .. }
            | CommandBody::XfrBlock { .. }
            | CommandBody::Secure { .. } => mt::RDR_TO_PC_DATA_BLOCK,
            CommandBody::IccPowerOff
            | CommandBody::GetSlotStatus
            | CommandBody::IccClock { .. }
            | CommandBody::T0Apdu { .. }
            | CommandBody::Mechanical { .. }
            | CommandBody::Abort => mt::RDR_TO_PC_SLOT_STATUS,
            CommandBody::GetParameters
            | CommandBody::ResetParameters
            | CommandBody::SetParameters(_) => mt::RDR_TO_PC_PARAMETERS,
            CommandBody::Escape { .. } => mt::RDR_TO_PC_ESCAPE,
            CommandBody::SetDataRateAndClockFrequency { .. } => {
                mt::RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY
            }
        }
    }

    /// Bytes after the header (`dwLength`).
    fn payload_len(&self) -> usize {
        match self {
            CommandBody::XfrBlock { data, .. }
            | CommandBody::Escape { data }
            | CommandBody::Secure { data, .. } => data.len(),
            CommandBody::SetParameters(p) => p.structure_len(),
            CommandBody::SetDataRateAndClockFrequency { .. } => 8,
            _ => 0,
        }
    }
}

/// A Bulk-OUT message: slot, sequence number and the message specific part.
///
/// Source: CCID 1.1 §6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command<'a> {
    /// `bSlot`.
    pub slot: Slot,
    /// `bSeq`.
    pub seq: Seq,
    /// The message specific part.
    pub body: CommandBody<'a>,
}

/// The `dwLength` rule of each Bulk-OUT type (`None` = any length).
fn length_rule(t: u8) -> Option<LengthRule> {
    match t {
        mt::PC_TO_RDR_XFR_BLOCK | mt::PC_TO_RDR_ESCAPE | mt::PC_TO_RDR_SECURE => None,
        mt::PC_TO_RDR_SET_PARAMETERS => Some(LengthRule::OneOf(&[5, 7])),
        mt::PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQUENCY => Some(LengthRule::Exactly(8)),
        _ => Some(LengthRule::Exactly(0)),
    }
}

fn bad_value(field: &'static str, offset: usize, value: u8) -> Error {
    Error::BadFieldValue {
        field,
        offset,
        value: u32::from(value),
    }
}

impl<'a> Command<'a> {
    /// Parse exactly one Bulk-OUT message from `buf`.
    ///
    /// Checks run in this order: header present, type known and Bulk-OUT, `dwLength` rule of
    /// the type, `dwLength` against [`Limits::max_message_len`], buffer shorter than
    /// `10 + dwLength` ([`Error::Truncated`]), longer ([`Error::TrailingBytes`]), then the
    /// fields. Device side rules (for example that `Secure` carries only INS 20h or 24h) are
    /// not checked.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    // One match arm per message type of a 14 entry table; splitting it would only scatter
    // the offsets that are meant to be read side by side.
    #[allow(clippy::too_many_lines)]
    pub fn parse(buf: &'a [u8], limits: &Limits) -> Result<Command<'a>, Error> {
        let frame = Frame::parse(buf, Direction::BulkOut, limits, length_rule)?;
        let h = frame.header;
        let payload = frame.payload();
        let (b7, b8, b9) = (h.specific[0], h.specific[1], h.specific[2]);
        let level = u16::from_le_bytes([b8, b9]);
        let body = match h.message_type {
            mt::PC_TO_RDR_ICC_POWER_ON => {
                frame.rfu(limits, 8)?;
                frame.rfu(limits, 9)?;
                CommandBody::IccPowerOn {
                    power_select: PowerSelect::from_u8(b7)
                        .ok_or_else(|| bad_value("bPowerSelect", 7, b7))?,
                }
            }
            mt::PC_TO_RDR_ICC_POWER_OFF
            | mt::PC_TO_RDR_GET_SLOT_STATUS
            | mt::PC_TO_RDR_GET_PARAMETERS
            | mt::PC_TO_RDR_RESET_PARAMETERS
            | mt::PC_TO_RDR_ABORT => {
                for off in 7..=9 {
                    frame.rfu(limits, off)?;
                }
                match h.message_type {
                    mt::PC_TO_RDR_ICC_POWER_OFF => CommandBody::IccPowerOff,
                    mt::PC_TO_RDR_GET_SLOT_STATUS => CommandBody::GetSlotStatus,
                    mt::PC_TO_RDR_GET_PARAMETERS => CommandBody::GetParameters,
                    mt::PC_TO_RDR_RESET_PARAMETERS => CommandBody::ResetParameters,
                    _ => CommandBody::Abort,
                }
            }
            mt::PC_TO_RDR_XFR_BLOCK => CommandBody::XfrBlock {
                bwi: b7,
                level_parameter: level,
                data: payload,
            },
            mt::PC_TO_RDR_SET_PARAMETERS => {
                frame.rfu(limits, 8)?;
                frame.rfu(limits, 9)?;
                if b7 > 1 {
                    return Err(bad_value("bProtocolNum", 7, b7));
                }
                CommandBody::SetParameters(ProtocolParameters::parse_structure(
                    h.message_type,
                    b7,
                    payload,
                    HEADER_LEN,
                )?)
            }
            mt::PC_TO_RDR_ESCAPE => {
                for off in 7..=9 {
                    frame.rfu(limits, off)?;
                }
                CommandBody::Escape { data: payload }
            }
            mt::PC_TO_RDR_ICC_CLOCK => {
                frame.rfu(limits, 8)?;
                frame.rfu(limits, 9)?;
                CommandBody::IccClock {
                    command: ClockCommand::from_u8(b7)
                        .ok_or_else(|| bad_value("bClockCommand", 7, b7))?,
                }
            }
            mt::PC_TO_RDR_T0_APDU => {
                if limits.strict_rfu && b7 > 3 {
                    return Err(Error::ReservedNonZero { offset: 7 });
                }
                CommandBody::T0Apdu {
                    changes: T0ApduChanges(b7),
                    class_get_response: b8,
                    class_envelope: b9,
                }
            }
            mt::PC_TO_RDR_SECURE => CommandBody::Secure {
                bwi: b7,
                level_parameter: level,
                data: payload,
            },
            mt::PC_TO_RDR_MECHANICAL => {
                frame.rfu(limits, 8)?;
                frame.rfu(limits, 9)?;
                CommandBody::Mechanical {
                    function: MechanicalFunction::from_u8(b7)
                        .ok_or_else(|| bad_value("bFunction", 7, b7))?,
                }
            }
            _ => {
                // PC_to_RDR_SetDataRateAndClockFrequency: the length rule guarantees 8 bytes.
                for off in 7..=9 {
                    frame.rfu(limits, off)?;
                }
                CommandBody::SetDataRateAndClockFrequency {
                    clock_khz: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    data_rate_bps: u32::from_le_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]),
                }
            }
        };
        Ok(Command {
            slot: h.slot,
            seq: h.seq,
            body,
        })
    }

    /// Number of bytes [`Command::encode_into`] writes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.body.payload_len()
    }

    /// Encode into `buf` and return the number of bytes written.
    ///
    /// Reserved bytes are written as zero. The size limits of [`Limits`] are not applied
    /// here.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` is shorter than [`Command::encoded_len`],
    /// [`Error::PayloadTooLarge`] if the payload does not fit `dwLength`.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let (dw_length, total) = check_fit(self.body.payload_len(), buf.len())?;
        let mut specific = [0u8; 3];
        match &self.body {
            CommandBody::IccPowerOn { power_select } => specific[0] = power_select.to_u8(),
            CommandBody::XfrBlock {
                bwi,
                level_parameter,
                ..
            }
            | CommandBody::Secure {
                bwi,
                level_parameter,
                ..
            } => {
                let l = level_parameter.to_le_bytes();
                specific = [*bwi, l[0], l[1]];
            }
            CommandBody::SetParameters(p) => specific[0] = p.protocol_num(),
            CommandBody::IccClock { command } => specific[0] = command.to_u8(),
            CommandBody::T0Apdu {
                changes,
                class_get_response,
                class_envelope,
            } => specific = [changes.0, *class_get_response, *class_envelope],
            CommandBody::Mechanical { function } => specific[0] = function.to_u8(),
            _ => {}
        }
        let header = Header {
            message_type: self.body.message_type(),
            dw_length,
            slot: self.slot,
            seq: self.seq,
            specific,
        };
        buf[..HEADER_LEN].copy_from_slice(&header.encode());
        let out = &mut buf[HEADER_LEN..total];
        match &self.body {
            CommandBody::XfrBlock { data, .. }
            | CommandBody::Escape { data }
            | CommandBody::Secure { data, .. } => out.copy_from_slice(data),
            CommandBody::SetParameters(p) => p.write_structure(out),
            CommandBody::SetDataRateAndClockFrequency {
                clock_khz,
                data_rate_bps,
            } => {
                out[..4].copy_from_slice(&clock_khz.to_le_bytes());
                out[4..].copy_from_slice(&data_rate_bps.to_le_bytes());
            }
            _ => {}
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_type_follows_table_6_1_1() {
        // from the spec: Table 6.1-1, column "Response"
        assert_eq!(
            CommandBody::IccPowerOff.response_type(),
            mt::RDR_TO_PC_SLOT_STATUS
        );
        assert_eq!(
            CommandBody::GetParameters.response_type(),
            mt::RDR_TO_PC_PARAMETERS
        );
        assert_eq!(
            CommandBody::Escape { data: &[] }.response_type(),
            mt::RDR_TO_PC_ESCAPE
        );
    }
}
