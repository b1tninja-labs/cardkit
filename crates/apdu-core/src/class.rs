//! Interpretation of the class byte CLA and the validity of INS.
//!
//! The decoding is a pure function of one byte; nothing here knows which commands a card
//! supports or whether it advertises logical channels (ISO/IEC 7816-4:2005 §5.1.1.2 ties
//! Table 3 to the card's third software function table, which is not read here).

use crate::chain::CHAINING_BIT;

/// The secure-messaging indication of a class byte.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1, Table 2 (bits 4 and 3 of `000x xxxx`) and Table 3 (bit 6
/// of `01xx xxxx`). Table 3 has two values only, so [`Proprietary`](Self::Proprietary) and
/// [`HeaderAuthenticated`](Self::HeaderAuthenticated) never come from a further-interindustry
/// class byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureMessaging {
    /// No SM or no indication (Table 2 `00`, Table 3 `0`).
    None,
    /// Proprietary SM format (Table 2 `01`).
    Proprietary,
    /// SM according to clause 6, command header not processed according to 6.2.3.1 (Table 2 `10`,
    /// Table 3 `1`).
    HeaderNotProcessed,
    /// SM according to clause 6, command header authenticated according to 6.2.3.1 (Table 2 `11`).
    HeaderAuthenticated,
}

/// A class byte read as ISO/IEC 7816-4:2005 §5.1.1 defines it.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3 (read through the `primarysource` ISO
/// collection on 2026-12-15; the bit patterns of both tables extracted in order). `FF` is invalid
/// "due to specifications in ISO/IEC 7816-3"; bit 8 set otherwise is the proprietary class, whose
/// other bits "the application-context defines"; `001x xxxx` is reserved for ISO/IEC JTC 1/SC 17.
///
/// Decoding does not know the card: Table 3 applies only to a card that announces five or more
/// logical channels (§5.1.1.2), and a card that does not announce chaining may still be sent a
/// class byte with bit 5 set. This type reports what the byte says, not what the card accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// `000x xxxx`: the first interindustry values (Table 2).
    FirstInterindustry {
        /// Bit 5: this command is not the last command of a chain (§5.1.1.1).
        chaining: bool,
        /// Bits 4 and 3.
        secure_messaging: SecureMessaging,
        /// Bits 2 and 1: the logical channel number, 0 to 3.
        channel: u8,
    },
    /// `01xx xxxx`: the further interindustry values (Table 3).
    FurtherInterindustry {
        /// Bit 5: this command is not the last command of a chain (§5.1.1.1).
        chaining: bool,
        /// Bit 6: [`SecureMessaging::HeaderNotProcessed`] when set, else [`SecureMessaging::None`].
        secure_messaging: SecureMessaging,
        /// Bits 4 to 1 plus four: the logical channel number, 4 to 19.
        channel: u8,
    },
    /// `001x xxxx`: reserved for future use by ISO/IEC JTC 1/SC 17.
    Reserved(u8),
    /// `1xxx xxxx` except `FF`: the proprietary class.
    Proprietary(u8),
    /// `FF`.
    Invalid,
}

impl Class {
    /// Reads a class byte.
    #[must_use]
    pub const fn decode(cla: u8) -> Self {
        let chaining = cla & CHAINING_BIT != 0;
        match cla {
            0xFF => Self::Invalid,
            0x80..=0xFE => Self::Proprietary(cla),
            0x20..=0x3F => Self::Reserved(cla),
            0x00..=0x1F => Self::FirstInterindustry {
                chaining,
                secure_messaging: match (cla >> 2) & 0b11 {
                    0b00 => SecureMessaging::None,
                    0b01 => SecureMessaging::Proprietary,
                    0b10 => SecureMessaging::HeaderNotProcessed,
                    _ => SecureMessaging::HeaderAuthenticated,
                },
                channel: cla & 0b11,
            },
            0x40..=0x7F => Self::FurtherInterindustry {
                chaining,
                secure_messaging: if cla & 0x20 != 0 {
                    SecureMessaging::HeaderNotProcessed
                } else {
                    SecureMessaging::None
                },
                channel: (cla & 0x0F) + 4,
            },
        }
    }

    /// The class byte this value stands for, or `None` when a field is out of its range
    /// (a first-interindustry channel above 3, a further-interindustry channel outside 4 to 19, or
    /// a secure-messaging value Table 3 cannot carry).
    #[must_use]
    pub const fn encode(self) -> Option<u8> {
        match self {
            Self::FirstInterindustry {
                chaining,
                secure_messaging,
                channel,
            } => {
                if channel > 3 {
                    return None;
                }
                let sm = match secure_messaging {
                    SecureMessaging::None => 0b00,
                    SecureMessaging::Proprietary => 0b01,
                    SecureMessaging::HeaderNotProcessed => 0b10,
                    SecureMessaging::HeaderAuthenticated => 0b11,
                };
                Some(((chaining as u8) << 4) | (sm << 2) | channel)
            }
            Self::FurtherInterindustry {
                chaining,
                secure_messaging,
                channel,
            } => {
                if channel < 4 || channel > 19 {
                    return None;
                }
                let sm = match secure_messaging {
                    SecureMessaging::None => 0,
                    SecureMessaging::HeaderNotProcessed => 1,
                    _ => return None,
                };
                Some(0x40 | (sm << 5) | ((chaining as u8) << 4) | (channel - 4))
            }
            Self::Reserved(b) if matches!(b, 0x20..=0x3F) => Some(b),
            Self::Proprietary(b) if matches!(b, 0x80..=0xFE) => Some(b),
            Self::Reserved(_) | Self::Proprietary(_) => None,
            Self::Invalid => Some(0xFF),
        }
    }

    /// The chaining flag, or `None` when the byte is not in an interindustry range, where bit 5
    /// is not defined as a chaining flag (§5.1.1.1: "in the interindustry class, bit 5 of CLA").
    #[must_use]
    pub const fn chaining(self) -> Option<bool> {
        match self {
            Self::FirstInterindustry { chaining, .. }
            | Self::FurtherInterindustry { chaining, .. } => Some(chaining),
            _ => None,
        }
    }

    /// The logical channel number, or `None` outside the interindustry ranges.
    #[must_use]
    pub const fn channel(self) -> Option<u8> {
        match self {
            Self::FirstInterindustry { channel, .. }
            | Self::FurtherInterindustry { channel, .. } => Some(channel),
            _ => None,
        }
    }

    /// True for `000x xxxx` and `01xx xxxx`.
    #[must_use]
    pub const fn is_interindustry(self) -> bool {
        matches!(
            self,
            Self::FirstInterindustry { .. } | Self::FurtherInterindustry { .. }
        )
    }
}

/// `cla` with the chaining bit set, or `None` when `cla` is not in an interindustry range.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.1 (bit 5 of CLA is the chaining control "in the
/// interindustry class", the other seven bits constant) and §5.1.1 Tables 2 and 3. The unchecked
/// [`set_chaining`](crate::set_chaining) is the plain bit operation; this one refuses `20` to
/// `3F`, `80` to `FF`, where bit 5 is not a chaining flag.
#[must_use]
pub const fn try_set_chaining(cla: u8) -> Option<u8> {
    match Class::decode(cla) {
        Class::FirstInterindustry { .. } | Class::FurtherInterindustry { .. } => {
            Some(cla | CHAINING_BIT)
        }
        _ => None,
    }
}

/// `cla` with the chaining bit cleared, or `None` when `cla` is not in an interindustry range.
///
/// Source: see [`try_set_chaining`].
#[must_use]
pub const fn try_clear_chaining(cla: u8) -> Option<u8> {
    match Class::decode(cla) {
        Class::FirstInterindustry { .. } | Class::FurtherInterindustry { .. } => {
            Some(cla & !CHAINING_BIT)
        }
        _ => None,
    }
}

/// True if `ins` is a valid instruction byte: the values `6X` and `9X` are invalid.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2 ("Due to specifications in ISO/IEC 7816-3, the values '6X'
/// and '9X' are invalid"). Which valid INS codes are defined is Table 4: see [`crate::ins_kind`]
/// and [`crate::Instruction`].
#[must_use]
pub const fn ins_is_valid(ins: u8) -> bool {
    !matches!(ins >> 4, 0x6 | 0x9)
}
