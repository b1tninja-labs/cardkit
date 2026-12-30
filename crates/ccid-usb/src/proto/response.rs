//! Bulk-IN messages, `RDR_to_PC_*`.

use crate::proto::command::Command;
use crate::proto::error::{Error, LengthRule};
use crate::proto::header::{
    Direction, Frame, HEADER_LEN, Header, Limits, Seq, Slot, check_fit, message_type as mt,
};
use crate::proto::params::{ProtocolParameters, T0_LEN, T1_LEN};
use crate::proto::status::{SlotError, SlotStatus};

/// `bClockStatus` of `RDR_to_PC_SlotStatus`.
///
/// Source: CCID 1.1 §6.2.2, offset 9. "All other values are RFU", carried as `Rfu` so the
/// byte survives a round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockStatus {
    /// 00h: the clock is running.
    Running,
    /// 01h: the clock is stopped in state L.
    StoppedLow,
    /// 02h: the clock is stopped in state H.
    StoppedHigh,
    /// 03h: the clock is stopped in an unknown state.
    StoppedUnknown,
    /// Any other value: reserved.
    Rfu(u8),
}

impl ClockStatus {
    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            ClockStatus::Running => 0,
            ClockStatus::StoppedLow => 1,
            ClockStatus::StoppedHigh => 2,
            ClockStatus::StoppedUnknown => 3,
            ClockStatus::Rfu(v) => v,
        }
    }

    /// Decode a wire value.
    #[must_use]
    pub fn from_u8(v: u8) -> ClockStatus {
        match v {
            0 => ClockStatus::Running,
            1 => ClockStatus::StoppedLow,
            2 => ClockStatus::StoppedHigh,
            3 => ClockStatus::StoppedUnknown,
            other => ClockStatus::Rfu(other),
        }
    }
}

/// The message specific part of a Bulk-IN message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseBody<'a> {
    /// `RDR_to_PC_DataBlock`, 80h, CCID 1.1 §6.2.1.
    DataBlock {
        /// `bChainParameter`, offset 9. At extended APDU level 00h..=03h and 10h give the
        /// chain position, otherwise it is RFU. The level is not known to the codec.
        chain_parameter: u8,
        /// `abData`: the ATR, or the ICC response data with SW1-SW2.
        data: &'a [u8],
    },
    /// `RDR_to_PC_SlotStatus`, 81h, CCID 1.1 §6.2.2.
    SlotStatus {
        /// `bClockStatus`, offset 9.
        clock_status: ClockStatus,
    },
    /// `RDR_to_PC_Parameters`, 82h, CCID 1.1 §6.2.3.
    ///
    /// `protocol` is `None` when `dwLength` is 0, which is how a CCID answers a
    /// `ResetParameters` or `SetParameters` it does not support (§6.2.3). A failed
    /// `SetParameters` still carries the current parameters, so `Some` can accompany a
    /// failed `bStatus`. `bProtocolNum` (offset 9) is derived from the variant; when there is
    /// no structure it is ignored on parsing and written as 00h.
    Parameters {
        /// The protocol data structure, if any.
        protocol: Option<ProtocolParameters>,
    },
    /// `RDR_to_PC_Escape`, 83h, CCID 1.1 §6.2.4.
    Escape {
        /// `abData`: opaque, manufacturer defined. The reserved byte at offset 9 is not kept
        /// and is written as 00h.
        data: &'a [u8],
    },
    /// `RDR_to_PC_DataRateAndClockFrequency`, 84h, CCID 1.1 §6.2.5.
    DataRateAndClockFrequency {
        /// `dwClockFrequency`, kHz, offset 10.
        clock_khz: u32,
        /// `dwDataRate`, bits per second, offset 14.
        data_rate_bps: u32,
    },
}

impl ResponseBody<'_> {
    /// The `bMessageType` of this message.
    #[must_use]
    pub fn message_type(&self) -> u8 {
        match self {
            ResponseBody::DataBlock { .. } => mt::RDR_TO_PC_DATA_BLOCK,
            ResponseBody::SlotStatus { .. } => mt::RDR_TO_PC_SLOT_STATUS,
            ResponseBody::Parameters { .. } => mt::RDR_TO_PC_PARAMETERS,
            ResponseBody::Escape { .. } => mt::RDR_TO_PC_ESCAPE,
            ResponseBody::DataRateAndClockFrequency { .. } => {
                mt::RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY
            }
        }
    }

    fn payload_len(&self) -> usize {
        match self {
            ResponseBody::DataBlock { data, .. } | ResponseBody::Escape { data } => data.len(),
            ResponseBody::Parameters { protocol } => protocol
                .as_ref()
                .map_or(0, ProtocolParameters::structure_len),
            ResponseBody::DataRateAndClockFrequency { .. } => 8,
            ResponseBody::SlotStatus { .. } => 0,
        }
    }
}

/// A Bulk-IN message.
///
/// Source: CCID 1.1 §6.2. The header is `bMessageType`, `dwLength`, `bSlot`, `bSeq`,
/// `bStatus`, `bError` and one message specific byte. `bStatus` and `bError` are kept raw;
/// see [`crate::proto::outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    /// `bSlot`, the same as in the command.
    pub slot: Slot,
    /// `bSeq`, the same as in the command.
    pub seq: Seq,
    /// `bStatus`.
    pub status: SlotStatus,
    /// `bError`.
    pub error: SlotError,
    /// The message specific part.
    pub body: ResponseBody<'a>,
}

fn length_rule(t: u8) -> Option<LengthRule> {
    match t {
        mt::RDR_TO_PC_DATA_BLOCK | mt::RDR_TO_PC_ESCAPE => None,
        mt::RDR_TO_PC_SLOT_STATUS => Some(LengthRule::Exactly(0)),
        mt::RDR_TO_PC_PARAMETERS => Some(LengthRule::OneOf(&[0, 5, 7])),
        _ => Some(LengthRule::Exactly(8)),
    }
}

impl<'a> Response<'a> {
    /// Parse exactly one Bulk-IN message from `buf`.
    ///
    /// The checks run in the order described at [`Command::parse`]. The command status is
    /// deliberately not consulted: a failed `SetParameters` still carries a full parameter
    /// structure, and an interrupted or failed command may carry a zero `dwLength`.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn parse(buf: &'a [u8], limits: &Limits) -> Result<Response<'a>, Error> {
        let frame = Frame::parse(buf, Direction::BulkIn, limits, length_rule)?;
        let h = frame.header;
        let payload = frame.payload();
        let byte9 = h.specific[2];
        let body = match h.message_type {
            mt::RDR_TO_PC_DATA_BLOCK => ResponseBody::DataBlock {
                chain_parameter: byte9,
                data: payload,
            },
            mt::RDR_TO_PC_SLOT_STATUS => ResponseBody::SlotStatus {
                clock_status: ClockStatus::from_u8(byte9),
            },
            mt::RDR_TO_PC_PARAMETERS => {
                let protocol = match payload.len() {
                    0 => None,
                    n => {
                        let expected = u8::from(n != T0_LEN);
                        debug_assert!(n == T0_LEN || n == T1_LEN);
                        if byte9 != expected {
                            return Err(Error::ProtocolStructureMismatch {
                                protocol_num: byte9,
                                dw_length: h.dw_length,
                            });
                        }
                        Some(ProtocolParameters::parse_structure(
                            h.message_type,
                            byte9,
                            payload,
                            HEADER_LEN,
                        )?)
                    }
                };
                ResponseBody::Parameters { protocol }
            }
            mt::RDR_TO_PC_ESCAPE => {
                frame.rfu(limits, 9)?;
                ResponseBody::Escape { data: payload }
            }
            _ => {
                // RDR_to_PC_DataRateAndClockFrequency: the length rule guarantees 8 bytes.
                frame.rfu(limits, 9)?;
                ResponseBody::DataRateAndClockFrequency {
                    clock_khz: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    data_rate_bps: u32::from_le_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]),
                }
            }
        };
        Ok(Response {
            slot: h.slot,
            seq: h.seq,
            status: SlotStatus(h.specific[0]),
            error: SlotError(h.specific[1]),
            body,
        })
    }

    /// Number of bytes [`Response::encode_into`] writes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.body.payload_len()
    }

    /// Encode into `buf` and return the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` is shorter than [`Response::encoded_len`],
    /// [`Error::PayloadTooLarge`] if the payload does not fit `dwLength`.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let (dw_length, total) = check_fit(self.body.payload_len(), buf.len())?;
        let byte9 = match &self.body {
            ResponseBody::DataBlock {
                chain_parameter, ..
            } => *chain_parameter,
            ResponseBody::SlotStatus { clock_status } => clock_status.to_u8(),
            ResponseBody::Parameters { protocol } => protocol
                .as_ref()
                .map_or(0, ProtocolParameters::protocol_num),
            ResponseBody::Escape { .. } | ResponseBody::DataRateAndClockFrequency { .. } => 0,
        };
        let header = Header {
            message_type: self.body.message_type(),
            dw_length,
            slot: self.slot,
            seq: self.seq,
            specific: [self.status.0, self.error.0, byte9],
        };
        buf[..HEADER_LEN].copy_from_slice(&header.encode());
        let out = &mut buf[HEADER_LEN..total];
        match &self.body {
            ResponseBody::DataBlock { data, .. } | ResponseBody::Escape { data } => {
                out.copy_from_slice(data);
            }
            ResponseBody::Parameters {
                protocol: Some(p), ..
            } => p.write_structure(out),
            ResponseBody::DataRateAndClockFrequency {
                clock_khz,
                data_rate_bps,
            } => {
                out[..4].copy_from_slice(&clock_khz.to_le_bytes());
                out[4..].copy_from_slice(&data_rate_bps.to_le_bytes());
            }
            ResponseBody::Parameters { protocol: None } | ResponseBody::SlotStatus { .. } => {}
        }
        Ok(total)
    }

    /// Whether this response answers `cmd`: same slot, same sequence number and the response
    /// type that CCID 1.1 Table 6.1-1 assigns to the command.
    ///
    /// Several Bulk-IN messages (for example a time extension followed by the final answer)
    /// can answer one command, all with the same `bSeq` (CCID 1.1 §3.1.3); this does not tell
    /// them apart, see [`crate::proto::outcome`].
    #[must_use]
    pub fn answers(&self, cmd: &Command<'_>) -> bool {
        self.slot == cmd.slot
            && self.seq == cmd.seq
            && self.body.message_type() == cmd.body.response_type()
    }
}
