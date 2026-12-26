//! The `SetParameters` protocol data structures that an Answer-to-Reset implies.
//!
//! [`select_protocol`] picks the protocol the card starts with and [`parameters_from_atr`] fills
//! the T=0 or T=1 structure of CCID 1.1 §6.1.7 from the interface bytes of ISO/IEC 7816-3:2006
//! §8.3, §10.2 and §11.4. Pure functions over [`apdu_core::Atr`]; the I/O is
//! `Reader::set_parameters_from_atr`.

use core::fmt;

use apdu_core::{Atr, ClockStop as CardClockStop, FiDiError};
use ccid_proto::{ClockStop, ProtocolParameters, T0Parameters, T1Parameters};

/// The `bmFindexDindex` of the default `Fi` = 372 and `Di` = 1: Table 7 code `0001` (372, 5 MHz,
/// the default `f (max.)`) and Table 8 code `0001`. ISO/IEC 7816-3:2006 §8.3.
const DEFAULT_FINDEX_DINDEX: u8 = 0x11;

/// `WI` when `TC2` is absent. ISO/IEC 7816-3:2006 §10.2.
const DEFAULT_WI: u8 = 10;

/// `IFSC` when the first `TA` for T=1 is absent. ISO/IEC 7816-3:2006 §11.4.2.
const DEFAULT_IFSC: u8 = 32;

/// `BWI` when the first `TB` for T=1 is absent. ISO/IEC 7816-3:2006 §11.4.3.
const DEFAULT_BWI: u8 = 4;

/// `CWI` when the first `TB` for T=1 is absent. ISO/IEC 7816-3:2006 §11.4.3.
const DEFAULT_CWI: u8 = 13;

/// Which `Fi` and `Di` a card in negotiable mode is asked to use.
///
/// In negotiable mode the default values keep applying until a PPS exchange succeeds, and `TA1`
/// only indicates what the card can do (ISO/IEC 7816-3:2006 §6.3.1, §9). A card in specific mode
/// (`TA2` present) fixes the values itself, so this choice does not apply to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiDiChoice {
    /// The values `TA1` indicates (the defaults when `TA1` is absent). A reader with automatic PPS
    /// (CCID 1.1 §5.1, 00000080h) performs the PPS exchange "according to the active parameters".
    Indicated,
    /// `Fi` = 372, `Di` = 1, whatever `TA1` says. ISO/IEC 7816-3:2006 §8.3.
    Default,
}

/// Why no structure can be derived from an ATR.
///
/// Source: the clause named on each variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AtrParametersError {
    /// `TA1` holds a reserved value of Table 7 or 8. ISO/IEC 7816-3:2006 §8.3.
    ReservedFiDi(FiDiError),
    /// `TA2` has bit 5 set: "implicit values (not defined by the interface bytes) shall apply",
    /// so the ATR does not say what `Fi` and `Di` are. ISO/IEC 7816-3:2006 §8.3 (Figure 15).
    ImplicitParameters,
    /// The protocol the card starts with is neither T=0 nor T=1; CCID 1.1 §6.1.7 defines no other
    /// structure that is not "reserved for future use".
    UnsupportedProtocol {
        /// The type `T`.
        t: u8,
    },
    /// `TC2` is `00h`, "reserved for future use". ISO/IEC 7816-3:2006 §10.2.
    ReservedWi,
    /// The first `TA` for T=1 is `00h` or `FFh`, "reserved for future use".
    /// ISO/IEC 7816-3:2006 §11.4.2.
    ReservedIfsc(u8),
    /// Bits 8 to 5 of the first `TB` for T=1 are above 9: "`A` to `F` are reserved".
    /// ISO/IEC 7816-3:2006 §11.4.3.
    ReservedBwi(u8),
    /// The card's Answer-to-Reset does not offer the protocol asked of
    /// `Reader::negotiate_pps`. ISO/IEC 7816-3:2006 §8.2.3.
    ProtocolNotOfferedByCard {
        /// The type `T`.
        t: u8,
    },
    /// The reader's `dwProtocols` does not list the protocol. CCID 1.1 §5.1.
    ProtocolNotSupportedByReader {
        /// The type `T`.
        t: u8,
    },
}

impl fmt::Display for AtrParametersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedFiDi(e) => write!(f, "TA1: {e}"),
            Self::ImplicitParameters => f.write_str("TA2 says the parameters are implicit"),
            Self::UnsupportedProtocol { t } => write!(f, "the card starts with T={t}"),
            Self::ReservedWi => f.write_str("TC2 is 00h, reserved"),
            Self::ReservedIfsc(v) => write!(f, "IFSC {v:#04x} is reserved"),
            Self::ReservedBwi(v) => write!(f, "BWI {v} is reserved"),
            Self::ProtocolNotOfferedByCard { t } => write!(f, "the card does not offer T={t}"),
            Self::ProtocolNotSupportedByReader { t } => {
                write!(f, "the reader's dwProtocols lacks T={t}")
            }
        }
    }
}

impl core::error::Error for AtrParametersError {}

/// The protocol the card starts with: the type `TA2` names when `TA2` is present (specific
/// mode), otherwise the first offered protocol, `TD1` (T=0 when `TD1` is absent).
///
/// Source: ISO/IEC 7816-3:2006 §6.3.1 (Figure 4: with `TA2` "the specific transmission
/// protocol", without it "the first offered transmission protocol"), §8.2.3 (`TD1`).
///
/// # Errors
///
/// [`AtrParametersError::UnsupportedProtocol`] for a type other than 0 and 1.
pub fn select_protocol(atr: &Atr<'_>) -> Result<u8, AtrParametersError> {
    let t = match atr.specific_mode() {
        Some(mode) => mode.protocol,
        None => atr.first_protocol(),
    };
    if t > 1 {
        return Err(AtrParametersError::UnsupportedProtocol { t });
    }
    Ok(t)
}

/// `bmFindexDindex` for `atr`.
///
/// Source: CCID 1.1 §6.1.7 (B7-4 `FI`, B3-0 `DI`, "index into the table 7 / 8"); ISO/IEC
/// 7816-3:2006 §8.3 (`TA1` is `Fi` over `Di` in those bit positions).
fn findex_dindex(atr: &Atr<'_>, choice: FiDiChoice) -> Result<u8, AtrParametersError> {
    let specific = atr.specific_mode();
    if let Some(mode) = specific {
        if mode.implicit_parameters {
            return Err(AtrParametersError::ImplicitParameters);
        }
    }
    // a card in specific mode fixes the values, whatever the caller prefers
    if choice == FiDiChoice::Default && specific.is_none() {
        return Ok(DEFAULT_FINDEX_DINDEX);
    }
    atr.fi_di().map_err(AtrParametersError::ReservedFiDi)?;
    Ok(atr.ta1().unwrap_or(DEFAULT_FINDEX_DINDEX))
}

/// `bClockStop`: what the card allows (Table 9), cut to what the reader can do.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Table 9); CCID 1.1 §6.1.7 (`bClockStop`), §5.1 (00000100h
/// "CCID can set ICC in clock stop mode").
fn clock_stop(atr: &Atr<'_>, reader_can_stop: bool) -> ClockStop {
    if !reader_can_stop {
        return ClockStop::NotAllowed;
    }
    match atr.clock_stop() {
        CardClockStop::NotSupported => ClockStop::NotAllowed,
        CardClockStop::StateL => ClockStop::Low,
        CardClockStop::StateH => ClockStop::High,
        CardClockStop::NoPreference => ClockStop::LowOrHigh,
    }
}

/// The structure `SetParameters` should carry for `atr` and the protocol `t` (0 or 1).
///
/// | Field | From |
/// |---|---|
/// | `bmFindexDindex` | `TA1`, see [`FiDiChoice`]; `11h` when absent |
/// | `bmTCCKST0` | `00h`; `bmTCCKST1` `10h` plus bit 0 = bit 1 of the first `TC` for T=1 (CRC) |
/// | `bGuardTime` | `TC1` (`N`) as it is (`FFh`: CCID 1.1 and §11.2 agree on 12 etu for T=0, 11 etu for T=1) |
/// | `bWaitingIntegerT0` | `TC2` (`WI`), 10 when absent |
/// | `bmWaitingIntegersT1` | first `TB` for T=1 (`BWI` high nibble, `CWI` low), `4` and `13` when absent |
/// | `bClockStop` | first `TA` for T=15, `00h` when the reader cannot stop the clock |
/// | `bIFSC` | first `TA` for T=1, 32 when absent |
/// | `bNadValue` | `00h`: the ATR carries no NAD |
///
/// The convention bit of `bmTCCKST` is left 0: CCID 1.1 §6.1.7 says "the CCID ignores this bit".
/// Reserved bits 7-2 of the first `TC` for T=1 are ignored.
///
/// Source: CCID 1.1 §6.1.7; ISO/IEC 7816-3:2006 §8.3 (`TA1`, `TC1`, Table 9), §10.2 (`TC2`),
/// §11.2 (`N` = 255), §11.4.2 to §11.4.4 (the first `TA`, `TB` and `TC` for T=1).
///
/// # Errors
///
/// [`AtrParametersError`] for a reserved value or implicit parameters; `t` above 1 is
/// [`AtrParametersError::UnsupportedProtocol`].
pub fn parameters_from_atr(
    atr: &Atr<'_>,
    t: u8,
    fi_di: FiDiChoice,
    reader_can_stop_clock: bool,
) -> Result<ProtocolParameters, AtrParametersError> {
    let findex_dindex = findex_dindex(atr, fi_di)?;
    let guard_time = atr.extra_guard_time();
    let clock_stop = clock_stop(atr, reader_can_stop_clock);
    match t {
        0 => {
            let waiting_integer = match atr.groups().get(1).and_then(|g| g.tc) {
                Some(0) => return Err(AtrParametersError::ReservedWi),
                Some(wi) => wi,
                None => DEFAULT_WI,
            };
            Ok(ProtocolParameters::T0(T0Parameters {
                findex_dindex,
                tcck_st0: 0x00,
                guard_time,
                waiting_integer,
                clock_stop,
            }))
        }
        1 => {
            let bytes = atr.protocol_bytes(1, 0).unwrap_or_default();
            let ifsc = match bytes.ta {
                Some(v @ (0x00 | 0xFF)) => return Err(AtrParametersError::ReservedIfsc(v)),
                Some(v) => v,
                None => DEFAULT_IFSC,
            };
            let (bwi, cwi) = match bytes.tb {
                Some(tb) => (tb >> 4, tb & 0x0F),
                None => (DEFAULT_BWI, DEFAULT_CWI),
            };
            if bwi > 9 {
                return Err(AtrParametersError::ReservedBwi(bwi));
            }
            let crc = bytes.tc.is_some_and(|tc| tc & 0x01 != 0);
            Ok(ProtocolParameters::T1(T1Parameters {
                findex_dindex,
                tcck_st1: 0x10 | u8::from(crc),
                guard_time,
                waiting_integers: (bwi << 4) | cwi,
                clock_stop,
                ifsc,
                nad: 0x00,
            }))
        }
        t => Err(AtrParametersError::UnsupportedProtocol { t }),
    }
}
