//! The T=0 and T=1 protocol data structures of `SetParameters` and `RDR_to_PC_Parameters`.

use crate::proto::error::{Error, LengthRule};

/// `bClockStop`: ICC clock stop support, 00h..=03h.
///
/// Source: CCID 1.1 §6.1.7 (the `bClockStop` rows of both structures).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockStop {
    /// 00h: stopping the clock is not allowed.
    NotAllowed,
    /// 01h: stop with the clock signal low.
    Low,
    /// 02h: stop with the clock signal high.
    High,
    /// 03h: stop with the clock signal either high or low.
    LowOrHigh,
}

impl ClockStop {
    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            ClockStop::NotAllowed => 0,
            ClockStop::Low => 1,
            ClockStop::High => 2,
            ClockStop::LowOrHigh => 3,
        }
    }

    /// Decode a wire value, `None` above 03h.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<ClockStop> {
        match v {
            0 => Some(ClockStop::NotAllowed),
            1 => Some(ClockStop::Low),
            2 => Some(ClockStop::High),
            3 => Some(ClockStop::LowOrHigh),
            _ => None,
        }
    }
}

/// Protocol data structure for T=0, 5 bytes (`dwLength` = 00000005h).
///
/// Source: CCID 1.1 §6.1.7 (request) and §6.2.3 (response), same layout. Offsets from the
/// message start: 10 `bmFindexDindex`, 11 `bmTCCKST0`, 12 `bGuardTimeT0`, 13
/// `bWaitingIntegerT0`, 14 `bClockStop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T0Parameters {
    /// `bmFindexDindex`: b7-4 FI, b3-0 DI (indexes into ISO/IEC 7816-3:1997 tables 7 and 8).
    pub findex_dindex: u8,
    /// `bmTCCKST0`: 00h or 02h. Bit 1 is the convention (0 direct, 1 inverse) and "the CCID
    /// ignores this bit". Kept raw.
    pub tcck_st0: u8,
    /// `bGuardTimeT0`: extra guard time, 0 to 254 etu; `FFh` is the same as 00h.
    pub guard_time: u8,
    /// `bWaitingIntegerT0`: WI, used to define WWT.
    pub waiting_integer: u8,
    /// `bClockStop`.
    pub clock_stop: ClockStop,
}

/// Protocol data structure for T=1, 7 bytes (`dwLength` = 00000007h).
///
/// Source: CCID 1.1 §6.1.7 (request) and §6.2.3 (response), same layout. Offsets from the
/// message start: 10 `bmFindexDindex`, 11 `bmTCCKST1`, 12 `bGuardTimeT1`, 13
/// `bmWaitingIntegersT1`, 14 `bClockStop`, 15 `bIFSC`, 16 `bNadValue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T1Parameters {
    /// `bmFindexDindex`, as for T=0.
    pub findex_dindex: u8,
    /// `bmTCCKST1`: 10h..=13h. Bit 0 is the checksum type (0 LRC, 1 CRC), bit 1 the
    /// convention. Kept raw; see [`T1Parameters::uses_crc`].
    pub tcck_st1: u8,
    /// `bGuardTimeT1`: extra guard time; `FFh` means the guard time is reduced by 1 etu.
    pub guard_time: u8,
    /// `bmWaitingIntegersT1`: b7-4 BWI (0-9 valid), b3-0 CWI (0-Fh valid).
    pub waiting_integers: u8,
    /// `bClockStop`.
    pub clock_stop: ClockStop,
    /// `bIFSC`: negotiated IFSC, 00h..=`FEh`.
    pub ifsc: u8,
    /// `bNadValue`: 00h if the CCID supports no value other than the default.
    pub nad: u8,
}

impl T1Parameters {
    /// BWI, the high nibble of `bmWaitingIntegersT1`.
    #[must_use]
    pub fn bwi(&self) -> u8 {
        self.waiting_integers >> 4
    }

    /// CWI, the low nibble of `bmWaitingIntegersT1`.
    #[must_use]
    pub fn cwi(&self) -> u8 {
        self.waiting_integers & 0x0F
    }

    /// Bit 0 of `bmTCCKST1`: `true` for CRC, `false` for LRC.
    #[must_use]
    pub fn uses_crc(&self) -> bool {
        self.tcck_st1 & 0x01 != 0
    }

    /// Bit 1 of `bmTCCKST1`: `true` for the inverse convention.
    #[must_use]
    pub fn inverse_convention(&self) -> bool {
        self.tcck_st1 & 0x02 != 0
    }
}

/// A protocol data structure together with the `bProtocolNum` that selects it.
///
/// Source: CCID 1.1 §6.1.7 and §6.2.3. The 2-wire, 3-wire and I2C structures (80h-82h) are
/// "not defined" by the specification and are not representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolParameters {
    /// `bProtocolNum` 00h, 5 bytes.
    T0(T0Parameters),
    /// `bProtocolNum` 01h, 7 bytes.
    T1(T1Parameters),
}

/// Length of the T=0 structure.
pub(crate) const T0_LEN: usize = 5;
/// Length of the T=1 structure.
pub(crate) const T1_LEN: usize = 7;

impl ProtocolParameters {
    /// `bProtocolNum` for this structure: 00h for T=0, 01h for T=1.
    #[must_use]
    pub fn protocol_num(&self) -> u8 {
        match self {
            ProtocolParameters::T0(_) => 0,
            ProtocolParameters::T1(_) => 1,
        }
    }

    /// Size of the structure on the wire: 5 or 7.
    #[must_use]
    pub fn structure_len(&self) -> usize {
        match self {
            ProtocolParameters::T0(_) => T0_LEN,
            ProtocolParameters::T1(_) => T1_LEN,
        }
    }

    /// Parse the structure that `protocol_num` selects from exactly `data`.
    ///
    /// `message_type` is only used to fill in [`Error::BadLength`].
    pub(crate) fn parse_structure(
        message_type: u8,
        protocol_num: u8,
        data: &[u8],
        first_offset: usize,
    ) -> Result<ProtocolParameters, Error> {
        let clock_stop = |index: usize| {
            ClockStop::from_u8(data[index]).ok_or(Error::BadFieldValue {
                field: "bClockStop",
                offset: first_offset + index,
                value: u32::from(data[index]),
            })
        };
        match (protocol_num, data.len()) {
            (0, T0_LEN) => Ok(ProtocolParameters::T0(T0Parameters {
                findex_dindex: data[0],
                tcck_st0: data[1],
                guard_time: data[2],
                waiting_integer: data[3],
                clock_stop: clock_stop(4)?,
            })),
            (1, T1_LEN) => Ok(ProtocolParameters::T1(T1Parameters {
                findex_dindex: data[0],
                tcck_st1: data[1],
                guard_time: data[2],
                waiting_integers: data[3],
                clock_stop: clock_stop(4)?,
                ifsc: data[5],
                nad: data[6],
            })),
            (0 | 1, n) => Err(Error::ProtocolStructureMismatch {
                protocol_num,
                dw_length: u32::try_from(n).unwrap_or(u32::MAX),
            }),
            _ => Err(Error::BadLength {
                message_type,
                expected: LengthRule::OneOf(&[5, 7]),
                got: u32::try_from(data.len()).unwrap_or(u32::MAX),
            }),
        }
    }

    /// Write the structure into `out`, which must be exactly [`Self::structure_len`] long.
    pub(crate) fn write_structure(self, out: &mut [u8]) {
        match self {
            ProtocolParameters::T0(p) => {
                out[..T0_LEN].copy_from_slice(&[
                    p.findex_dindex,
                    p.tcck_st0,
                    p.guard_time,
                    p.waiting_integer,
                    p.clock_stop.to_u8(),
                ]);
            }
            ProtocolParameters::T1(p) => {
                out[..T1_LEN].copy_from_slice(&[
                    p.findex_dindex,
                    p.tcck_st1,
                    p.guard_time,
                    p.waiting_integers,
                    p.clock_stop.to_u8(),
                    p.ifsc,
                    p.nad,
                ]);
            }
        }
    }
}
