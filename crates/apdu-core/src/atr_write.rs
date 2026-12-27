//! Writing an Answer-to-Reset, the card's side of [`Atr::parse`](crate::Atr::parse).
//!
//! Source: ISO/IEC 7816-3:2006 §8 (§8.1 `TS`, §8.2 the structure, §8.3 the global interface bytes).
//!
//! The caller states what the card offers ([`AtrSpec`]); `T0`, the presence bits of every `TDi` and `TCK` are
//! computed. What the standard forbids or reserves in the structure and in the global bytes is refused. The bytes
//! specific to a protocol (`TC2` apart, whose `00` is refused) are written as given and not judged.
//!
//! `TB1` and `TB2` cannot be written: they are deprecated and "the card should not transmit them" (§8.3).

use core::fmt;

use crate::atr::{Classes, FiDi, FiDiError, MAX_ATR_LEN, TS_DIRECT, TS_INVERSE};

/// Bits of `Y`: `TA`, `TB`, `TC` and `TD` follow (§8.2.3).
const Y_TA: u8 = 0x10;
const Y_TB: u8 = 0x20;
const Y_TC: u8 = 0x40;
const Y_TD: u8 = 0x80;

/// The most historical bytes `K`, four bits of `T0`, can announce (§8.2.4).
const MAX_HISTORICAL: usize = 15;

/// One group of interface bytes from the third on (`TAi TBi TCi`, `i > 2`), with the type `T` that the `TD` before
/// it carries. A group with no byte is a `TD` that only offers its type.
///
/// Source: ISO/IEC 7816-3:2006 §8.2.3 ("After T from 0 to 14, `TAi` `TBi` and `TCi` are specific to the transmission
/// protocol T. After T=15 ... global").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AtrGroup {
    /// The type `T`, 0 to 15, in bits 4 to 1 of `TD(i-1)`.
    pub t: u8,
    /// `TAi`, if present.
    pub ta: Option<u8>,
    /// `TBi`, if present.
    pub tb: Option<u8>,
    /// `TCi`, if present.
    pub tc: Option<u8>,
}

/// What a card's Answer-to-Reset says. [`AtrSpec::DEFAULT`] is `3B 00`: T=0 offered by default, default values.
///
/// The chain of `TD` bytes is `TD1` with the type [`first_protocol`](Self::first_protocol), then one `TD` for each
/// of [`groups`](Self::groups), so `groups[0]` gives `TD2` and the bytes `TA3 TB3 TC3`.
///
/// Source: ISO/IEC 7816-3:2006 §8.2 (Table 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtrSpec<'a> {
    /// [`TS_DIRECT`] or [`TS_INVERSE`] (§8.1).
    pub ts: u8,
    /// `TA1`: `Fi` and `Di` (§8.3).
    pub ta1: Option<u8>,
    /// `TC1`: the extra guard time integer `N` (§8.3).
    pub tc1: Option<u8>,
    /// The type of `TD1`, the first offered protocol; `None` writes no `TD1`, which offers T=0 only (§8.2.3).
    pub first_protocol: Option<u8>,
    /// `TA2`, the specific mode byte (§8.3, Figure 15). Needs `TD1`.
    pub ta2: Option<u8>,
    /// `TC2`, `WI` of T=0 (§10.2). Needs `TD1`.
    pub tc2: Option<u8>,
    /// The third group onwards. Needs `TD1`.
    pub groups: &'a [AtrGroup],
    /// The historical bytes, at most 15 (§8.2.4).
    pub historical: &'a [u8],
}

/// Why an [`AtrSpec`] cannot be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtrWriteError {
    /// `ts` is neither `3B` nor `3F` (§8.1).
    BadInitialByte {
        /// The byte given.
        ts: u8,
    },
    /// More than 15 historical bytes (§8.2.4).
    HistoricalTooLong {
        /// How many were given.
        len: usize,
    },
    /// A type `T` above 15, which four bits cannot hold (§8.2.3).
    InvalidType {
        /// The value given.
        t: u8,
    },
    /// `TD1` would encode T=15 (§8.2.3, "T=15 is invalid in TD1").
    Type15InTd1,
    /// The types are not in ascending order (§8.2.3).
    ProtocolOrder,
    /// `TA2`, `TC2` or a later group is given and `first_protocol` is not: they are announced by `TD1` (§8.2.3).
    NoFirstProtocol,
    /// `TA1` holds a reserved value of Table 7 or 8 (§8.3).
    ReservedTa1(FiDiError),
    /// Bit 7 or 6 of `TA2` is set; they are reserved (§8.3).
    ReservedTa2 {
        /// The byte given.
        ta2: u8,
    },
    /// `TA2` names T=15, which "does not refer to a transmission protocol" (§8.2.3).
    Ta2Type15 {
        /// The byte given.
        ta2: u8,
    },
    /// `TC2` is `00`, a reserved `WI` (§10.2).
    ReservedTc2,
    /// Bits 6 to 1 of the first `TA` for T=15 are not one of the values of Table 10 (§8.3).
    ReservedClasses {
        /// The byte given.
        ta: u8,
    },
    /// The first `TB` for T=15 has bit 8 clear and is not `00` (§8.3).
    ReservedSpu {
        /// The byte given.
        tb: u8,
    },
    /// A global byte after T=15 that §8.3 does not define: a `TC`, or a second `TA` or `TB` position.
    ReservedGlobalByte,
    /// The Answer-to-Reset would be longer than [`MAX_ATR_LEN`] (§8.1, §8.2.1).
    TooLong,
    /// `out` cannot hold the Answer-to-Reset.
    BufferTooSmall {
        /// Bytes of the Answer-to-Reset.
        needed: usize,
        /// Bytes of `out`.
        available: usize,
    },
}

impl fmt::Display for AtrWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BadInitialByte { ts } => write!(f, "initial character {ts:#04x} is not 3B or 3F"),
            Self::HistoricalTooLong { len } => {
                write!(f, "{len} historical bytes exceed {MAX_HISTORICAL}")
            }
            Self::InvalidType { t } => write!(f, "protocol type {t} does not fit four bits"),
            Self::Type15InTd1 => f.write_str("TD1 cannot encode T=15"),
            Self::ProtocolOrder => f.write_str("protocol types are not in ascending order"),
            Self::NoFirstProtocol => f.write_str("interface bytes after TD1 are given without it"),
            Self::ReservedTa1(e) => write!(f, "TA1: {e}"),
            Self::ReservedTa2 { ta2 } => write!(f, "TA2 {ta2:#04x} sets a reserved bit"),
            Self::Ta2Type15 { ta2 } => write!(f, "TA2 {ta2:#04x} names T=15, not a protocol"),
            Self::ReservedTc2 => f.write_str("TC2 00 is reserved"),
            Self::ReservedClasses { ta } => {
                write!(f, "class indicator of TA {ta:#04x} after T=15 is reserved")
            }
            Self::ReservedSpu { tb } => write!(f, "TB {tb:#04x} after T=15 is reserved"),
            Self::ReservedGlobalByte => f.write_str("a global byte that is not defined"),
            Self::TooLong => write!(f, "Answer-to-Reset exceeds {MAX_ATR_LEN} bytes"),
            Self::BufferTooSmall { needed, available } => {
                write!(
                    f,
                    "Answer-to-Reset of {needed} bytes does not fit {available}"
                )
            }
        }
    }
}

impl core::error::Error for AtrWriteError {}

/// Appends to a buffer of the longest Answer-to-Reset.
struct Out {
    bytes: [u8; MAX_ATR_LEN],
    len: usize,
}

impl Out {
    fn push(&mut self, b: u8) -> Result<(), AtrWriteError> {
        *self.bytes.get_mut(self.len).ok_or(AtrWriteError::TooLong)? = b;
        self.len += 1;
        Ok(())
    }
}

/// The presence bits of one group.
fn presence(ta: Option<u8>, tb: Option<u8>, tc: Option<u8>, td: bool) -> u8 {
    let bit = |present: bool, value: u8| if present { value } else { 0 };
    bit(ta.is_some(), Y_TA) | bit(tb.is_some(), Y_TB) | bit(tc.is_some(), Y_TC) | bit(td, Y_TD)
}

impl AtrSpec<'_> {
    /// `3B 00`.
    pub const DEFAULT: Self = Self {
        ts: TS_DIRECT,
        ta1: None,
        tc1: None,
        first_protocol: None,
        ta2: None,
        tc2: None,
        groups: &[],
        historical: &[],
    };

    fn check(&self) -> Result<(), AtrWriteError> {
        if !matches!(self.ts, TS_DIRECT | TS_INVERSE) {
            return Err(AtrWriteError::BadInitialByte { ts: self.ts });
        }
        if self.historical.len() > MAX_HISTORICAL {
            return Err(AtrWriteError::HistoricalTooLong {
                len: self.historical.len(),
            });
        }
        if self.first_protocol.is_none()
            && (self.ta2.is_some() || self.tc2.is_some() || !self.groups.is_empty())
        {
            return Err(AtrWriteError::NoFirstProtocol);
        }
        let mut last = 0;
        for t in self
            .first_protocol
            .into_iter()
            .chain(self.groups.iter().map(|g| g.t))
        {
            if t > 15 {
                return Err(AtrWriteError::InvalidType { t });
            }
            if t < last {
                return Err(AtrWriteError::ProtocolOrder);
            }
            last = t;
        }
        if self.first_protocol == Some(15) {
            return Err(AtrWriteError::Type15InTd1);
        }
        if let Some(ta1) = self.ta1 {
            FiDi::from_byte(ta1).map_err(AtrWriteError::ReservedTa1)?;
        }
        if let Some(ta2) = self.ta2 {
            if ta2 & 0x60 != 0 {
                return Err(AtrWriteError::ReservedTa2 { ta2 });
            }
            if ta2 & 0x0F == 15 {
                return Err(AtrWriteError::Ta2Type15 { ta2 });
            }
        }
        if self.tc2 == Some(0) {
            return Err(AtrWriteError::ReservedTc2);
        }
        for (i, g) in self.groups.iter().filter(|g| g.t == 15).enumerate() {
            if g.tc.is_some() || (i > 0 && (g.ta.is_some() || g.tb.is_some())) {
                return Err(AtrWriteError::ReservedGlobalByte);
            }
            if let Some(ta) = g.ta {
                if Classes::from_bits(ta).is_none() {
                    return Err(AtrWriteError::ReservedClasses { ta });
                }
            }
            if let Some(tb) = g.tb {
                if tb != 0 && tb & 0x80 == 0 {
                    return Err(AtrWriteError::ReservedSpu { tb });
                }
            }
        }
        Ok(())
    }

    fn write(&self, out: &mut Out) -> Result<(), AtrWriteError> {
        // The type of TD(i), i from 1: TD1 is the first protocol, TD(i) the type of the group i+1.
        let td = |i: usize| {
            if i == 1 {
                self.first_protocol
            } else {
                self.groups.get(i - 2).map(|g| g.t)
            }
        };
        let group = |i: usize| match i {
            1 => (self.ta1, None, self.tc1),
            2 => (self.ta2, None, self.tc2),
            _ => self
                .groups
                .get(i - 3)
                .map_or((None, None, None), |g| (g.ta, g.tb, g.tc)),
        };
        // `check` has bounded the historical bytes to 15, so `K` fits four bits.
        let k = u8::try_from(self.historical.len()).map_err(|_| AtrWriteError::TooLong)?;

        out.push(self.ts)?;
        let (ta, tb, tc) = group(1);
        out.push(presence(ta, tb, tc, td(1).is_some()) | k)?;
        let mut i = 1;
        loop {
            let (ta, tb, tc) = group(i);
            for b in [ta, tb, tc].into_iter().flatten() {
                out.push(b)?;
            }
            let Some(t) = td(i) else { break };
            let (ta, tb, tc) = group(i + 1);
            out.push(presence(ta, tb, tc, td(i + 1).is_some()) | t)?;
            i += 1;
        }
        for &b in self.historical {
            out.push(b)?;
        }
        // §8.2.5: TCK is absent when T=0 alone is indicated, possibly by default.
        if self.first_protocol.is_some_and(|t| t != 0) || self.groups.iter().any(|g| g.t != 0) {
            let tck = out.bytes[1..out.len].iter().fold(0, |a, b| a ^ b);
            out.push(tck)?;
        }
        Ok(())
    }

    /// Writes the Answer-to-Reset, `TS` to the last historical byte or `TCK`, and returns its length. A buffer of
    /// [`MAX_ATR_LEN`] bytes always suffices; `out` is not touched on an error.
    ///
    /// # Errors
    ///
    /// An [`AtrWriteError`] naming the first rule the value breaks.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.1, §8.2 (Table 6), §8.2.5 (`TCK`), §8.3.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, AtrWriteError> {
        self.check()?;
        let mut built = Out {
            bytes: [0; MAX_ATR_LEN],
            len: 0,
        };
        self.write(&mut built)?;
        let needed = built.len;
        let available = out.len();
        out.get_mut(..needed)
            .ok_or(AtrWriteError::BufferTooSmall { needed, available })?
            .copy_from_slice(&built.bytes[..needed]);
        Ok(needed)
    }
}
