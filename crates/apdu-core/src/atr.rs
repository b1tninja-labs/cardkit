//! Answer-to-Reset: the structure of the byte string a card sends after a reset.
//!
//! Source: ISO/IEC 7816-3:2006 §8 (§8.1 characters, §8.2 the Answer-to-Reset, §8.3 global interface bytes).
//!
//! This parses the *structure* only: which interface bytes are present, which protocols are offered, the historical
//! bytes and the check byte. The structure of the historical bytes is ISO/IEC 7816-4 §8.1.1 and is read by [`Historical`](crate::Historical), not here.
//!
//! `TA1` is decoded by [`FiDi`] (Tables 7 and 8 of §8.3, read from the PDF text in raw mode and cross-checked cell by
//! cell against the layout extraction), and the waiting times that depend on it (§11.4.3, §11.2) by [`FiDi::bwt`],
//! [`FiDi::cwt`] and [`FiDi::bgt`]. [`Atr::ta1`] still returns the raw byte.

use core::fmt;

/// Longest Answer-to-Reset this module accepts, in bytes, counting the initial character `TS`.
///
/// Source: ISO/IEC 7816-3:2006 §8.1 ("The initial character TS is followed by a sequence of at most 32
/// characters") and §8.2.1 (Table 6: "a string of at most 32 bytes"). Table 6 shows the string from `T0` and
/// §8.2.5 leaves `TS` out of the check sum, so the 32 bytes exclude `TS`; with it the longest string is 33.
pub const MAX_ATR_LEN: usize = 33;

/// `TS` of the direct convention, as a decoded byte.
///
/// Source: ISO/IEC 7816-3:2006 §8.1 ("decoded by direct convention, the conveyed byte is equal to '3B'").
pub const TS_DIRECT: u8 = 0x3B;

/// `TS` of the inverse convention, as a decoded byte.
///
/// Source: ISO/IEC 7816-3:2006 §8.1 ("decoded by inverse convention, the conveyed byte is equal to '3F'").
pub const TS_INVERSE: u8 = 0x3F;

/// Interface-byte groups an Answer-to-Reset can hold: each group costs at least one byte (its `TD`) and `T0`
/// is the first byte after `TS`, so at most `MAX_ATR_LEN - 2` groups fit.
const MAX_GROUPS: usize = MAX_ATR_LEN - 2;

/// Why an Answer-to-Reset did not parse.
///
/// Every variant is a distinct condition; none is a catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtrError {
    /// Fewer than the two bytes `TS` and `T0` that every Answer-to-Reset has.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1 (the format character `T0` is mandatory).
    TooShort,
    /// More than [`MAX_ATR_LEN`] bytes.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1, §8.2.1.
    TooLong {
        /// The length supplied.
        len: usize,
    },
    /// The first byte is neither [`TS_DIRECT`] nor [`TS_INVERSE`].
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1.
    BadInitialByte {
        /// The byte supplied.
        ts: u8,
    },
    /// A byte that `T0` or a `TD` announces (interface byte or historical byte) is not there.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.2, §8.2.3, §8.2.4.
    Truncated,
    /// The types in `TD1`, `TD2` and so on are not in ascending order.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3 ("shall be in ascending numerical order"; equal types are taken as
    /// allowed, since a type can have more than one group of interface bytes).
    ProtocolOrder,
    /// `TD1` encodes T=15, which the standard makes invalid there.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3 ("T=15 is invalid in TD1").
    Type15InTd1,
    /// The check byte `TCK` is required (a protocol other than T=0 is offered) and absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.5.
    MissingCheck,
    /// Bytes remain after the last historical byte and `TCK` is not required.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.5 ("If only T=0 is indicated, possibly by default, then TCK shall be
    /// absent").
    TrailingBytes,
    /// `T0` to `TCK` do not exclusive-or to `00`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.5 ("Any other value is invalid").
    BadCheck,
}

impl fmt::Display for AtrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort => f.write_str("Answer-to-Reset shorter than TS and T0"),
            Self::TooLong { len } => {
                write!(f, "Answer-to-Reset of {len} bytes exceeds {MAX_ATR_LEN}")
            }
            Self::BadInitialByte { ts } => write!(f, "initial character {ts:#04x} is not 3B or 3F"),
            Self::Truncated => f.write_str("Answer-to-Reset ends inside an announced field"),
            Self::ProtocolOrder => f.write_str("protocol types are not in ascending order"),
            Self::Type15InTd1 => f.write_str("TD1 encodes T=15"),
            Self::MissingCheck => f.write_str("TCK is required and absent"),
            Self::TrailingBytes => f.write_str("bytes after the historical bytes with no TCK due"),
            Self::BadCheck => f.write_str("exclusive-or of T0 to TCK is not 00"),
        }
    }
}

impl core::error::Error for AtrError {}

/// The set of protocol types `T` (0 to 15) an Answer-to-Reset offers.
///
/// Source: ISO/IEC 7816-3:2006 §8.2.3 (the type `T` is bits 4 to 1 of each `TD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ProtocolSet(u16);

impl ProtocolSet {
    /// Whether type `t` is in the set; `t` above 15 is never in it.
    #[must_use]
    pub const fn contains(self, t: u8) -> bool {
        t < 16 && self.0 & (1 << t) != 0
    }

    /// The set as a bit mask: bit `t` is set when type `t` is offered.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    const fn with(self, t: u8) -> Self {
        Self(self.0 | (1 << t))
    }
}

/// The interface bytes of one group: `TAi`, `TBi`, `TCi` and `TDi`, each present or not.
///
/// Source: ISO/IEC 7816-3:2006 §8.2.3 (bits 5, 6, 7 and 8 of the byte that conveys `Yi` say whether `TAi`, `TBi`,
/// `TCi` and `TDi` follow, in that order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Group {
    /// `TAi`, if present.
    pub ta: Option<u8>,
    /// `TBi`, if present.
    pub tb: Option<u8>,
    /// `TCi`, if present.
    pub tc: Option<u8>,
    /// `TDi`, if present.
    pub td: Option<u8>,
}

impl Group {
    /// The protocol type `T` that `TDi` encodes, bits 4 to 1.
    #[must_use]
    pub fn td_type(&self) -> Option<u8> {
        self.td.map(|td| td & 0x0F)
    }
}

/// `TA2`, the specific mode byte.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Figure 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecificMode {
    /// Bit 8 is 0: the card can change between negotiable and specific mode.
    pub can_change_mode: bool,
    /// Bit 5 is 1: implicit values apply and `Fi` and `Di` of `TA1` do not.
    pub implicit_parameters: bool,
    /// The type `T` of bits 4 to 1.
    pub protocol: u8,
}

/// The clock-stop indicator `X`, bits 8 and 7 of the first `TA` for T=15.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Table 9; the default is "clock stop not supported").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockStop {
    /// `00`: not supported.
    NotSupported,
    /// `01`: supported, state L preferred.
    StateL,
    /// `10`: supported, state H preferred.
    StateH,
    /// `11`: supported, no preference.
    NoPreference,
}

/// The classes of operating conditions a card accepts, bits 6 to 1 of the first `TA` for T=15.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Table 10; the default is "only class A supported").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Classes {
    /// Class A.
    pub a: bool,
    /// Class B.
    pub b: bool,
    /// Class C.
    pub c: bool,
}

impl Classes {
    /// Decodes bits 6 to 1 of `Y`; the six values the table lists give `Some`, any other value is reserved and
    /// gives `None`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 10).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        let (a, b, c) = match bits & 0x3F {
            0b00_0001 => (true, false, false),
            0b00_0010 => (false, true, false),
            0b00_0100 => (false, false, true),
            0b00_0011 => (true, true, false),
            0b00_0110 => (false, true, true),
            0b00_0111 => (true, true, true),
            _ => return None,
        };
        Some(Self { a, b, c })
    }
}

/// The clock rate conversion integer `Fi` of `TA1`, with the maximum clock frequency its row of Table 7 allows.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Table 7, bits 8 to 5). The unused values (`0111`, `1000`, `1110`, `1111`) are
/// reserved for future use and have no `Fi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fi {
    value: u16,
    f_max_khz: u32,
}

impl Fi {
    /// The default `Fd`, used until a PPS exchange succeeds and when `TA1` is absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1 ("Fd = 372"), §8.3 (the default of `Fi` is 372 with 5 MHz).
    pub const DEFAULT: Self = Self {
        value: 372,
        f_max_khz: 5_000,
    };

    /// Decodes bits 8 to 5 of `TA1`; the low nibble of `bits` is used, the high one ignored. `None` for a
    /// reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 7). `f (max.)` is kept in kHz because 7,5 MHz is a row.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        let (value, f_max_khz) = match bits & 0x0F {
            0b0000 => (372, 4_000),
            0b0001 => (372, 5_000),
            0b0010 => (558, 6_000),
            0b0011 => (744, 8_000),
            0b0100 => (1116, 12_000),
            0b0101 => (1488, 16_000),
            0b0110 => (1860, 20_000),
            0b1001 => (512, 5_000),
            0b1010 => (768, 7_500),
            0b1011 => (1024, 10_000),
            0b1100 => (1536, 15_000),
            0b1101 => (2048, 20_000),
            _ => return None,
        };
        Some(Self { value, f_max_khz })
    }

    /// `Fi` itself: the number of clock cycles of an etu when `Di` is 1.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.value
    }

    /// The maximum clock frequency `f (max.)` the card supports with this `Fi`, in kHz.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 7, second row).
    #[must_use]
    pub const fn f_max_khz(self) -> u32 {
        self.f_max_khz
    }

    /// Checks a clock frequency against §5.2.3: at least 1 MHz always; at most 5 MHz during activation and cold
    /// reset; at most this `Fi`'s `f (max.)` once the card has answered.
    ///
    /// The standard words the second limit as "At least during activation ... the maximum value shall be 5 MHz"
    /// and the third as "For the maximum value supported by the card, see Table 7"; reading the second as the
    /// limit before the card's `TA1` is known and the third as the limit after it is this crate's reading.
    ///
    /// # Errors
    ///
    /// [`ClockError`] naming the limit that was broken.
    ///
    /// Source: ISO/IEC 7816-3:2006 §5.2.3, §8.3 (Table 7).
    pub const fn check_clock(self, f_hz: u32, phase: ClockPhase) -> Result<(), ClockError> {
        if f_hz < CLOCK_MIN_HZ {
            return Err(ClockError::BelowMinimum { f_hz });
        }
        match phase {
            ClockPhase::ActivationOrColdReset => {
                if f_hz > CLOCK_ACTIVATION_MAX_HZ {
                    return Err(ClockError::AboveActivationMaximum { f_hz });
                }
            }
            ClockPhase::Operation => {
                let f_max_hz = self.f_max_khz * 1_000;
                if f_hz > f_max_hz {
                    return Err(ClockError::AboveCardMaximum { f_hz, f_max_hz });
                }
            }
        }
        Ok(())
    }
}

/// The lowest clock frequency CLK may carry, 1 MHz.
///
/// Source: ISO/IEC 7816-3:2006 §5.2.3 ("The minimum value shall be 1 MHz").
pub const CLOCK_MIN_HZ: u32 = 1_000_000;

/// The highest clock frequency allowed at least during activation and cold reset, 5 MHz.
///
/// Source: ISO/IEC 7816-3:2006 §5.2.3 ("At least during activation ... and cold reset ..., the maximum value shall
/// be 5 MHz").
pub const CLOCK_ACTIVATION_MAX_HZ: u32 = 5_000_000;

/// When a clock frequency is being checked: the card's `f (max.)` is not known yet during activation.
///
/// Source: ISO/IEC 7816-3:2006 §5.2.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockPhase {
    /// Activation and cold reset: 5 MHz at most, whatever the card will later say.
    ActivationOrColdReset,
    /// After the Answer-to-Reset: the card's `f (max.)` of Table 7 is the limit.
    Operation,
}

/// Why a clock frequency was refused.
///
/// Source: ISO/IEC 7816-3:2006 §5.2.3 (minimum 1 MHz; maximum 5 MHz during activation and cold reset; "For the
/// maximum value supported by the card, see Table 7").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    /// Below 1 MHz.
    BelowMinimum {
        /// The frequency checked, in hertz.
        f_hz: u32,
    },
    /// Above 5 MHz during activation or cold reset.
    AboveActivationMaximum {
        /// The frequency checked, in hertz.
        f_hz: u32,
    },
    /// Above the `f (max.)` the card's `Fi` row of Table 7 gives.
    AboveCardMaximum {
        /// The frequency checked, in hertz.
        f_hz: u32,
        /// The card's `f (max.)`, in hertz.
        f_max_hz: u32,
    },
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BelowMinimum { f_hz } => write!(f, "clock {f_hz} Hz is below 1 MHz"),
            Self::AboveActivationMaximum { f_hz } => {
                write!(
                    f,
                    "clock {f_hz} Hz is above 5 MHz during activation or cold reset"
                )
            }
            Self::AboveCardMaximum { f_hz, f_max_hz } => {
                write!(
                    f,
                    "clock {f_hz} Hz is above the card's f (max.) of {f_max_hz} Hz"
                )
            }
        }
    }
}

impl core::error::Error for ClockError {}

/// The baud rate adjustment integer `Di` of `TA1`.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (Table 8, bits 4 to 1). `0000` and `1010` to `1111` are reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Di(u8);

impl Di {
    /// The default `Dd`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1 ("Dd = 1"), §8.3.
    pub const DEFAULT: Self = Self(1);

    /// Decodes bits 4 to 1 of `TA1`; the high nibble of `bits` is ignored. `None` for a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 8).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        let value = match bits & 0x0F {
            0b0001 => 1,
            0b0010 => 2,
            0b0011 => 4,
            0b0100 => 8,
            0b0101 => 16,
            0b0110 => 32,
            0b0111 => 64,
            0b1000 => 12,
            0b1001 => 20,
            _ => return None,
        };
        Some(Self(value))
    }

    /// `Di` itself.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// Why `TA1` (or `PPS1`, encoded the same way) did not decode.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 (unused values are reserved for future use), §9.2 (`PPS1` is encoded as `TA1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiDiError {
    /// Bits 8 to 5 are a reserved value of Table 7. Checked before `Di`.
    ReservedFi {
        /// The four bits.
        bits: u8,
    },
    /// Bits 4 to 1 are a reserved value of Table 8.
    ReservedDi {
        /// The four bits.
        bits: u8,
    },
}

impl fmt::Display for FiDiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ReservedFi { bits } => write!(f, "Fi code {bits:04b} is reserved"),
            Self::ReservedDi { bits } => write!(f, "Di code {bits:04b} is reserved"),
        }
    }
}

impl core::error::Error for FiDiError {}

/// A duration in clock cycles of CLK, kept as an exact fraction because an etu of `F / D` cycles is not a whole
/// number when `D` does not divide `F` (372 / 64 = 5,8125).
///
/// Source: ISO/IEC 7816-3:2006 §7.1 (the etu is `F / D` clock cycles).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockCycles {
    /// Numerator, in 1/`den` clock cycles.
    pub num: u64,
    /// Denominator, never 0.
    pub den: u64,
}

impl ClockCycles {
    /// The same duration in lowest terms, so two equal durations compare equal.
    #[must_use]
    pub const fn reduced(self) -> Self {
        let (mut a, mut b) = (self.num, self.den);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        // `den` is never 0, so `a` is at least 1.
        Self {
            num: self.num / a,
            den: self.den / a,
        }
    }

    /// Rounded down to a whole number of cycles.
    #[must_use]
    pub const fn floor(self) -> u64 {
        self.num / self.den
    }

    /// Rounded up to a whole number of cycles.
    #[must_use]
    pub const fn ceil(self) -> u64 {
        self.num.div_ceil(self.den)
    }

    /// The duration in nanoseconds at a clock of `f_hz` hertz, rounded up; `None` for 0 Hz or an overflow.
    #[must_use]
    pub fn nanos_ceil(self, f_hz: u32) -> Option<u64> {
        if f_hz == 0 {
            return None;
        }
        let num = u128::from(self.num) * 1_000_000_000;
        let den = u128::from(self.den) * u128::from(f_hz);
        u64::try_from(num.div_ceil(den)).ok()
    }
}

/// Why a waiting time was not computed.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.3 (BWI is zero to nine, "A" to "F" reserved; CWI is zero to fifteen) and §10.2
/// (WI of `TC2` over eight bits "except the value '00' reserved for future use").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimingError {
    /// `WI` of `00`.
    ReservedWi,
    /// BWI above 9.
    ReservedBwi(u8),
    /// CWI above 15.
    InvalidCwi(u8),
}

impl fmt::Display for TimingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ReservedWi => write!(f, "WI 00 is reserved"),
            Self::ReservedBwi(v) => write!(f, "BWI {v} is reserved (0 to 9 are defined)"),
            Self::InvalidCwi(v) => write!(f, "CWI {v} is above 15"),
        }
    }
}

impl core::error::Error for TimingError {}

/// A pair `Fi`, `Di`: the transmission parameters `F` and `D` that fix the etu, as indicated by `TA1` or proposed
/// by `PPS1`.
///
/// Source: ISO/IEC 7816-3:2006 §7.1 (etu = `F / D` clock cycles), §8.3 (`TA1`), §9.2 (`PPS1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiDi {
    /// `Fi`, with its `f (max.)`.
    pub fi: Fi,
    /// `Di`.
    pub di: Di,
}

impl FiDi {
    /// `Fd` and `Dd`: 372 and 1.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1, §8.3.
    pub const DEFAULT: Self = Self {
        fi: Fi::DEFAULT,
        di: Di::DEFAULT,
    };

    /// The `Fd` that §11.4.3 puts in the block waiting time whatever `Fi` is negotiated.
    const FD: u64 = 372;

    /// Decodes a `TA1` or `PPS1` byte: bits 8 to 5 are `Fi`, bits 4 to 1 are `Di`.
    ///
    /// # Errors
    ///
    /// [`FiDiError`] for a reserved value; reserved values are for future use and are not guessed at.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Tables 7 and 8).
    pub const fn from_byte(byte: u8) -> Result<Self, FiDiError> {
        let Some(fi) = Fi::from_bits(byte >> 4) else {
            return Err(FiDiError::ReservedFi { bits: byte >> 4 });
        };
        let Some(di) = Di::from_bits(byte & 0x0F) else {
            return Err(FiDiError::ReservedDi { bits: byte & 0x0F });
        };
        Ok(Self { fi, di })
    }

    /// The byte that encodes this pair. Where two codes give the same `Fi` (`0000` and `0001` are both 372) the one
    /// that [`Fi::from_bits`] decoded is not remembered, so this returns the code with the higher `f (max.)`.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        let fi = match self.fi.value {
            372 if self.fi.f_max_khz == 4_000 => 0b0000,
            372 => 0b0001,
            558 => 0b0010,
            744 => 0b0011,
            1116 => 0b0100,
            1488 => 0b0101,
            1860 => 0b0110,
            512 => 0b1001,
            768 => 0b1010,
            1024 => 0b1011,
            1536 => 0b1100,
            _ => 0b1101,
        };
        let di = match self.di.0 {
            1 => 0b0001,
            2 => 0b0010,
            4 => 0b0011,
            8 => 0b0100,
            16 => 0b0101,
            32 => 0b0110,
            64 => 0b0111,
            12 => 0b1000,
            _ => 0b1001,
        };
        (fi << 4) | di
    }

    /// The etu in clock cycles: `F / D`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §7.1.
    #[must_use]
    pub const fn etu(self) -> ClockCycles {
        ClockCycles {
            num: self.fi.value as u64,
            den: self.di.0 as u64,
        }
    }

    /// `n` etu in clock cycles. A numerator that does not fit 64 bits (only `n` above `u64::MAX / Fi`, which no
    /// waiting time of the standard comes near) saturates at `u64::MAX`, so the duration is then too short.
    #[must_use]
    pub const fn etus(self, n: u64) -> ClockCycles {
        ClockCycles {
            num: n.saturating_mul(self.fi.value as u64),
            den: self.di.0 as u64,
        }
    }

    /// The bit rate in bits per second at a clock of `f_hz` hertz, `f * D / F`, rounded down (one etu carries
    /// one bit of the character frame).
    ///
    /// Source: ISO/IEC 7816-3:2006 §7.1 (etu = `F / D` cycles, so the rate is its inverse).
    #[must_use]
    pub fn bit_rate(self, f_hz: u32) -> u32 {
        // D / F is below 1 for every pair in Tables 7 and 8, so the result never exceeds `f_hz`.
        u32::try_from(u64::from(f_hz) * u64::from(self.di.0) / u64::from(self.fi.value))
            .unwrap_or(u32::MAX)
    }

    /// The character waiting time of T=1, `(11 + 2^CWI) etu`.
    ///
    /// # Errors
    ///
    /// [`TimingError::InvalidCwi`] above 15.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.3.
    pub const fn cwt(self, cwi: u8) -> Result<ClockCycles, TimingError> {
        if cwi > 15 {
            return Err(TimingError::InvalidCwi(cwi));
        }
        Ok(self.etus(11 + (1u64 << cwi)))
    }

    /// The block waiting time of T=1, `11 etu + 2^BWI * 960 * Fd / f`: the etu term follows the negotiated `F` and
    /// `D`, the second term is counted in clock cycles with the default `Fd` = 372 whatever `Fi` is.
    ///
    /// # Errors
    ///
    /// [`TimingError::ReservedBwi`] above 9.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.3 (formula read from the PDF in raw and layout extraction; `Fd` over `f`
    /// is the fraction, multiplying `2^BWI * 960`). The grouping is the one place the printed formula is two-dimensional.
    pub const fn bwt(self, bwi: u8) -> Result<ClockCycles, TimingError> {
        if bwi > 9 {
            return Err(TimingError::ReservedBwi(bwi));
        }
        let d = self.di.0 as u64;
        Ok(ClockCycles {
            num: 11 * self.fi.value as u64 + (1u64 << bwi) * 960 * Self::FD * d,
            den: d,
        })
    }

    /// The guard time `GT = 12 etu + R x N / f` of §8.3 in clock cycles: `self` fixes the etu (`F`, `D`), `r` is
    /// the pair `R = Fi / Di` (`R = F / D`, that is `r == self`, when T=15 is absent from the Answer-to-Reset;
    /// `Fi / Di` of `TA1` when it is present). `n` is `TC1`. `N` = 255 is `GT = 12 etu` here, the value for the PPS
    /// exchange and for T=0; T=1 reads 255 differently, see [`FiDi::t1_character_guard_time`]. The result is in
    /// lowest terms.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (`TC1`).
    #[must_use]
    pub const fn guard_time(self, r: Self, n: u8) -> ClockCycles {
        if n == 255 {
            return self.etus(12).reduced();
        }
        let (f, d) = (self.fi.value as u64, self.di.0 as u64);
        let (fr, dr) = (r.fi.value as u64, r.di.0 as u64);
        ClockCycles {
            num: 12 * f * dr + n as u64 * fr * d,
            den: d * dr,
        }
        .reduced()
    }

    /// The character guard time `CGT` of T=1: `GT` of [`FiDi::guard_time`] for `N` = 0 to 254, and 11 etu for
    /// `N` = 255 "in both directions of transmission".
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.2.
    #[must_use]
    pub const fn t1_character_guard_time(self, r: Self, n: u8) -> ClockCycles {
        if n == 255 {
            return self.etus(11).reduced();
        }
        self.guard_time(r, n)
    }

    /// The waiting time of T=0, `WT = WI x 960 x Fi / f`, in clock cycles (`WI x 960 x Fi`); `Fi` is this pair's.
    ///
    /// # Errors
    ///
    /// [`TimingError::ReservedWi`] for `WI` = 0.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2 (formula read in raw and layout extraction: `WI`, `960`, `Fi` over `f`).
    pub const fn t0_waiting_time(self, wi: u8) -> Result<ClockCycles, TimingError> {
        if wi == 0 {
            return Err(TimingError::ReservedWi);
        }
        Ok(ClockCycles {
            num: wi as u64 * 960 * self.fi.value as u64,
            den: 1,
        })
    }

    /// The delay of at least 16 etu the interface device keeps between the leading edge of the last received
    /// character and the leading edge of the character that starts a command when `D` = 64 in T=0; `None` for any
    /// other `D`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2.
    #[must_use]
    pub const fn t0_command_delay_at_d64(self) -> Option<ClockCycles> {
        if self.di.0 == 64 {
            Some(self.etus(16))
        } else {
            None
        }
    }

    /// The block guard time of T=1, 22 etu.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.2.
    #[must_use]
    pub const fn bgt(self) -> ClockCycles {
        self.etus(22)
    }
}

/// The use of SPU (contact C6) by the card, from the first `TB` for T=15.
///
/// Source: ISO/IEC 7816-3:2006 §8.3 ("Coded over bits 7 to 1, the use is either standard (bit 8 set to 0), or
/// proprietary (bit 8 set to 1). The value '00' indicates that the card does not use SPU. ... reserves for future
/// use any other value where bit 8 is set to 0"; the default is "SPU not used").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpuUse {
    /// `TB` absent or `00`.
    NotUsed,
    /// Bit 8 clear and bits 7 to 1 not all zero: reserved for future use.
    Reserved(u8),
    /// Bit 8 set: proprietary use, bits 7 to 1 as given.
    Proprietary(u8),
}

/// The transmission parameters an Answer-to-Reset leaves in force, by `TA2`.
///
/// Source: ISO/IEC 7816-3:2006 §6.3.1 (Figure 4), §8.3 (`TA2`, Figure 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartingParameters {
    /// No `TA2`: the default `Fd` and `Dd` continue until a PPS exchange; `indicated` is `TA1`'s offer.
    Negotiable {
        /// The `Fi` and `Di` `TA1` indicates (the defaults when `TA1` is absent).
        indicated: FiDi,
    },
    /// `TA2` with bit 5 clear: the `Fi` and `Di` of `TA1` apply.
    Specific(FiDi),
    /// `TA2` with bit 5 set: implicit values apply, which the interface bytes do not define.
    SpecificImplicit,
}

/// A parsed Answer-to-Reset, borrowing its historical bytes from the input.
///
/// Source: ISO/IEC 7816-3:2006 §8.2 (Table 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atr<'a> {
    ts: u8,
    t0: u8,
    groups: [Group; MAX_GROUPS],
    group_count: usize,
    historical: &'a [u8],
    check: Option<u8>,
    protocols: ProtocolSet,
}

impl<'a> Atr<'a> {
    /// Parses `bytes`, the Answer-to-Reset as decoded to bytes, starting with `TS`.
    ///
    /// The check byte is verified when the standard requires it. A reader may or may not hand `TS` to the host;
    /// this function needs it.
    ///
    /// # Errors
    ///
    /// An [`AtrError`] naming the first rule the bytes break.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AtrError> {
        if bytes.len() > MAX_ATR_LEN {
            return Err(AtrError::TooLong { len: bytes.len() });
        }
        let [ts, t0, rest @ ..] = bytes else {
            return Err(AtrError::TooShort);
        };
        if !matches!(*ts, TS_DIRECT | TS_INVERSE) {
            return Err(AtrError::BadInitialByte { ts: *ts });
        }
        let (ts, t0) = (*ts, *t0);

        let mut groups = [Group::default(); MAX_GROUPS];
        let mut group_count = 0;
        let mut rest = rest;
        let mut y = t0 >> 4;
        let mut last_type: Option<u8> = None;
        let mut protocols = ProtocolSet::default();
        while y != 0 {
            let mut group = Group::default();
            for (bit, slot) in [
                (0x1, &mut group.ta),
                (0x2, &mut group.tb),
                (0x4, &mut group.tc),
                (0x8, &mut group.td),
            ] {
                if y & bit != 0 {
                    let (&byte, tail) = rest.split_first().ok_or(AtrError::Truncated)?;
                    *slot = Some(byte);
                    rest = tail;
                }
            }
            groups[group_count] = group;
            group_count += 1;
            y = match group.td {
                Some(td) => {
                    let t = td & 0x0F;
                    if group_count == 1 && t == 15 {
                        return Err(AtrError::Type15InTd1);
                    }
                    if last_type.is_some_and(|prev| t < prev) {
                        return Err(AtrError::ProtocolOrder);
                    }
                    last_type = Some(t);
                    protocols = protocols.with(t);
                    td >> 4
                }
                None => 0,
            };
        }
        // Absent TD1 offers T=0 only (§8.2.3: "the only offer is T=0").
        if group_count == 0 || groups[0].td.is_none() {
            protocols = ProtocolSet::default().with(0);
        }

        let k = usize::from(t0 & 0x0F);
        if rest.len() < k {
            return Err(AtrError::Truncated);
        }
        let (historical, rest) = rest.split_at(k);

        // §8.2.5: TCK is absent exactly when T=0 alone is indicated, possibly by default.
        let check_required = protocols != ProtocolSet::default().with(0);
        let check = match (check_required, rest) {
            (false, []) => None,
            (true, []) => return Err(AtrError::MissingCheck),
            (true, [tck]) => Some(*tck),
            _ => return Err(AtrError::TrailingBytes),
        };
        if check.is_some() && bytes[1..].iter().fold(0, |acc, b| acc ^ b) != 0 {
            return Err(AtrError::BadCheck);
        }

        Ok(Self {
            ts,
            t0,
            groups,
            group_count,
            historical,
            check,
            protocols,
        })
    }

    /// The initial character, [`TS_DIRECT`] or [`TS_INVERSE`].
    #[must_use]
    pub const fn ts(&self) -> u8 {
        self.ts
    }

    /// The format byte `T0`.
    #[must_use]
    pub const fn t0(&self) -> u8 {
        self.t0
    }

    /// The historical bytes `T1` to `TK`; their structure is read by [`Historical`](crate::Historical) (ISO/IEC 7816-4:2005 §8.1.1).
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.4.
    #[must_use]
    pub const fn historical_bytes(&self) -> &'a [u8] {
        self.historical
    }

    /// The check byte, when the Answer-to-Reset carries one.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.5.
    #[must_use]
    pub const fn tck(&self) -> Option<u8> {
        self.check
    }

    /// The protocol types offered. With no `TD1` the set is `{0}`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3 ("If TD1 is absent, then the only offer is T=0").
    #[must_use]
    pub const fn protocols(&self) -> ProtocolSet {
        self.protocols
    }

    /// The first offered protocol: the type in `TD1`, or 0 when `TD1` is absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3.
    #[must_use]
    pub fn first_protocol(&self) -> u8 {
        self.groups().first().and_then(Group::td_type).unwrap_or(0)
    }

    /// The interface-byte groups, in order: element 0 is `TA1 TB1 TC1 TD1`, element 1 is `TA2 TB2 TC2 TD2`.
    #[must_use]
    pub fn groups(&self) -> &[Group] {
        &self.groups[..self.group_count]
    }

    /// `TA1`, raw. Its high nibble is `Fi` and its low nibble `Di` (ISO/IEC 7816-3:2006 §8.3); [`Atr::fi_di`] decodes it.
    #[must_use]
    pub fn ta1(&self) -> Option<u8> {
        self.groups().first().and_then(|g| g.ta)
    }

    /// `Fi` and `Di` indicated by `TA1`; the defaults (372, 1, 5 MHz) when `TA1` is absent.
    ///
    /// This does not look at `TA2`: when the card is in specific mode and bit 5 of `TA2` is 1, the implicit
    /// values apply and the indicated ones do not (see [`SpecificMode::implicit_parameters`]);
    /// [`Atr::starting_parameters`] applies that rule.
    ///
    /// # Errors
    ///
    /// [`FiDiError`] when `TA1` holds a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Tables 7 and 8; "default values are Fi = 372, Di = 1").
    pub fn fi_di(&self) -> Result<FiDi, FiDiError> {
        self.ta1().map_or(Ok(FiDi::DEFAULT), FiDi::from_byte)
    }

    /// The transmission parameters the Answer-to-Reset leaves in force, by `TA2` (§6.3.1, §8.3).
    ///
    /// * No `TA2` (negotiable mode): `Fd` and `Dd` continue until a PPS exchange; `TA1` is only what the card
    ///   indicates ([`StartingParameters::Negotiable`]), so a reserved `TA1` is an error here.
    /// * `TA2` with bit 5 clear: the `Fi` and `Di` of `TA1` apply ([`StartingParameters::Specific`]).
    /// * `TA2` with bit 5 set: implicit values apply that the interface bytes do not define
    ///   ([`StartingParameters::SpecificImplicit`]); `TA1` does not apply and is not decoded, so a reserved
    ///   `TA1` is not an error.
    ///
    /// # Errors
    ///
    /// [`FiDiError`] when `TA1` is decoded and holds a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §8.3 (`TA2`, Figure 15).
    pub fn starting_parameters(&self) -> Result<StartingParameters, FiDiError> {
        match self.specific_mode() {
            None => self
                .fi_di()
                .map(|indicated| StartingParameters::Negotiable { indicated }),
            Some(m) if m.implicit_parameters => Ok(StartingParameters::SpecificImplicit),
            Some(_) => self.fi_di().map(StartingParameters::Specific),
        }
    }

    /// The waiting integer `WI` of `TC2`, 10 when `TC2` is absent. `00` is returned as it is; it is reserved
    /// ([`FiDi::t0_waiting_time`] refuses it).
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2 ("If TC2 is absent, then the default value is WI = 10").
    #[must_use]
    pub fn waiting_integer(&self) -> u8 {
        self.groups().get(1).and_then(|g| g.tc).unwrap_or(10)
    }

    /// `R` for the guard time: the `Fi / Di` of `TA1` when T=15 is present in the Answer-to-Reset, otherwise the
    /// pair that fixes the etu.
    fn guard_ratio(&self, etu: FiDi) -> Result<FiDi, FiDiError> {
        if self.protocols.contains(15) {
            self.fi_di()
        } else {
            Ok(etu)
        }
    }

    /// The guard time `GT` of §8.3 for this card's `TC1`, with `etu` the pair in force: see [`FiDi::guard_time`].
    ///
    /// # Errors
    ///
    /// [`FiDiError`] when T=15 is present and `TA1` holds a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (`TC1`).
    pub fn guard_time(&self, etu: FiDi) -> Result<ClockCycles, FiDiError> {
        Ok(etu.guard_time(self.guard_ratio(etu)?, self.extra_guard_time()))
    }

    /// The character guard time `CGT` of T=1 for this card's `TC1`: see [`FiDi::t1_character_guard_time`].
    ///
    /// # Errors
    ///
    /// [`FiDiError`] when T=15 is present and `TA1` holds a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (`TC1`), §11.2.
    pub fn t1_character_guard_time(&self, etu: FiDi) -> Result<ClockCycles, FiDiError> {
        Ok(etu.t1_character_guard_time(self.guard_ratio(etu)?, self.extra_guard_time()))
    }

    /// The extra guard time integer `N`, `TC1`; 0 when `TC1` is absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 ("TC1 encodes the extra guard time integer (N) from 0 to 255 ... The
    /// default value is N = 0"). 255 has a protocol-dependent meaning that is not applied here.
    #[must_use]
    pub fn extra_guard_time(&self) -> u8 {
        self.groups().first().and_then(|g| g.tc).unwrap_or(0)
    }

    /// `TA2` decoded, when present.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Figure 15).
    #[must_use]
    pub fn specific_mode(&self) -> Option<SpecificMode> {
        let ta2 = self.groups().get(1)?.ta?;
        Some(SpecificMode {
            can_change_mode: ta2 & 0x80 == 0,
            implicit_parameters: ta2 & 0x10 != 0,
            protocol: ta2 & 0x0F,
        })
    }

    /// The type `T` that qualifies group `index` (0 based, so group 2, `TA3 TB3 TC3 TD3`, is index 2): the type
    /// in the `TD` of the group before it. `None` for index 0 and 1, whose bytes are global or fixed to T=0
    /// (`TC2`), and past the last group.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3 ("For i > 2, `TDi-1` encodes `Yi` and T"; "After T from 0 to 14, `TAi` `TBi`
    /// and `TCi` are specific to the transmission protocol T. After T=15 ... global").
    #[must_use]
    pub fn group_type(&self, index: usize) -> Option<u8> {
        if index < 2 {
            return None;
        }
        self.groups().get(index)?;
        self.groups().get(index - 1)?.td_type()
    }

    /// The `n`th (from 0) group of interface bytes specific to protocol `t`, among the groups `TA3` onward.
    /// For T=1 the first one is `TA3 TB3 TC3` (IFSC, block and waiting times and the redundancy code, which
    /// ISO/IEC 7816-3:2006 §11.4 defines and this crate does not decode).
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3 ("each one is unambiguously identified by its position after the
    /// first, the second ... occurrence of T in TDi-1 for i > 2").
    #[must_use]
    pub fn protocol_bytes(&self, t: u8, n: usize) -> Option<Group> {
        if t > 14 {
            return None;
        }
        (2..self.group_count)
            .filter(|&i| self.group_type(i) == Some(t))
            .nth(n)
            .map(|i| self.groups[i])
    }

    /// The first group of global bytes qualified by T=15: its `TA` is the clock-stop and class indicator, its
    /// `TB` the SPU use.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (the first TA and the first TB for T=15).
    #[must_use]
    pub fn type_15_bytes(&self) -> Option<Group> {
        (2..self.group_count)
            .find(|&i| self.group_type(i) == Some(15))
            .map(|i| self.groups[i])
    }

    /// The use of SPU, from the first `TB` for T=15; [`SpuUse::NotUsed`] when it is absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3.
    #[must_use]
    pub fn spu_use(&self) -> SpuUse {
        match self.type_15_bytes().and_then(|g| g.tb) {
            None | Some(0x00) => SpuUse::NotUsed,
            Some(tb) if tb & 0x80 != 0 => SpuUse::Proprietary(tb & 0x7F),
            Some(tb) => SpuUse::Reserved(tb),
        }
    }

    /// The clock-stop indicator `X`; [`ClockStop::NotSupported`] when the first `TA` for T=15 is absent.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 9).
    #[must_use]
    pub fn clock_stop(&self) -> ClockStop {
        match self.type_15_bytes().and_then(|g| g.ta).map(|ta| ta >> 6) {
            Some(0b01) => ClockStop::StateL,
            Some(0b10) => ClockStop::StateH,
            Some(0b11) => ClockStop::NoPreference,
            _ => ClockStop::NotSupported,
        }
    }

    /// The classes of operating conditions; class A only when the first `TA` for T=15 is absent. `None` is a
    /// reserved value of bits 6 to 1.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (Table 10).
    #[must_use]
    pub fn classes(&self) -> Option<Classes> {
        match self.type_15_bytes().and_then(|g| g.ta) {
            Some(ta) => Classes::from_bits(ta),
            None => Classes::from_bits(0b00_0001),
        }
    }
}
