//! Answer-to-Reset: the structure of the byte string a card sends after a reset.
//!
//! Source: ISO/IEC 7816-3:2006 §8 (§8.1 characters, §8.2 the Answer-to-Reset, §8.3 global interface bytes).
//!
//! This parses the *structure* only: which interface bytes are present, which protocols are offered, the historical
//! bytes and the check byte. The structure of the historical bytes is ISO/IEC 7816-4 §8.1.1 and is read by [`Historical`](crate::Historical), not here. The
//! `Fi` and `Di` tables of §8.3 (Tables 7 and 8) are not decoded either: the extracted table text lists the
//! columns out of order, so [`Atr::ta1`] returns the raw byte.

use core::fmt;

/// Longest Answer-to-Reset this module accepts, in bytes, counting the initial character `TS`.
///
/// Source: ISO/IEC 7816-3:2006 §8.1 ("The initial character TS is followed by a sequence of at most 32
/// characters") and §8.2.1 (Table 6: "a string of at most 32 bytes"). The two sentences can be read as 32
/// including `TS` or 32 after it; this crate takes the wider reading, so 33.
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

    /// `TA1`, raw. Its high nibble is `Fi` and its low nibble `Di` (ISO/IEC 7816-3:2006 §8.3); the tables that
    /// map them to values are not decoded here. Absent means `Fi` 372, `Di` 1 and 5 MHz.
    #[must_use]
    pub fn ta1(&self) -> Option<u8> {
        self.groups().first().and_then(|g| g.ta)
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
