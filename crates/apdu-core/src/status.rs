//! Status words and their generic ISO classification.

use core::fmt;

/// The two status bytes `SW1 SW2` that end every response APDU.
///
/// Source: SP 800-73-5 Part 2 §3.1.1 (`SW1 SW2` tables); CCID 1.1 §7.3 (`abData = Data, SW1,
/// SW2`). The generic meaning of the values is in [`StatusClass`].
///
/// This type carries no PIV meaning: names such as "security status not satisfied" for `6982`
/// belong to the layer that knows the command set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StatusWord(pub u16);

impl StatusWord {
    /// `9000`, successful execution.
    ///
    /// Source: SP 800-73-5 Part 2 §3.1.1 (`'90' '00'` Successful execution).
    pub const SUCCESS: Self = Self(0x9000);

    /// Builds a status word from its two bytes.
    #[must_use]
    pub const fn new(sw1: u8, sw2: u8) -> Self {
        Self(u16::from_be_bytes([sw1, sw2]))
    }

    /// The first status byte.
    #[must_use]
    pub const fn sw1(self) -> u8 {
        self.0.to_be_bytes()[0]
    }

    /// The second status byte.
    #[must_use]
    pub const fn sw2(self) -> u8 {
        self.0.to_be_bytes()[1]
    }

    /// The two bytes in wire order, `[SW1, SW2]`.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    /// `6700`, wrong length with no further indication.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 5 (`6700`); ISO/IEC 7816-3:2006 §12.2.1,
    /// Table 14 (T=0: process aborted due to a wrong length).
    pub const WRONG_LENGTH: Self = Self(0x6700);

    /// `6883`, the last command of the chain is expected.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.1 (the answer to a command that is not the last of a
    /// chain), Table 6.
    pub const LAST_COMMAND_OF_CHAIN_EXPECTED: Self = Self(0x6883);

    /// `6884`, command chaining is not supported.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.1, Table 6.
    pub const COMMAND_CHAINING_NOT_SUPPORTED: Self = Self(0x6884);

    /// `6B00`, wrong parameters P1-P2.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 5 (`6B00`).
    pub const WRONG_PARAMETERS_P1_P2: Self = Self(0x6B00);

    /// `6D00`, instruction code not supported or invalid.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 5 (`6D00`); ISO/IEC 7816-3:2006 §12.2.1,
    /// Table 14 (T=0: process aborted due to an invalid or not supported instruction code, and
    /// the answer of a card that does not support ENVELOPE, §12.2.7).
    pub const INSTRUCTION_NOT_SUPPORTED: Self = Self(0x6D00);

    /// `6E00`, class not supported.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 5 (`6E00`).
    pub const CLASS_NOT_SUPPORTED: Self = Self(0x6E00);

    /// `6F00`, no precise diagnosis.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 5 (`6F00`).
    pub const NO_PRECISE_DIAGNOSIS: Self = Self(0x6F00);

    /// True only for `9000`. `61xx` is not success: more data is waiting.
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 == Self::SUCCESS.0
    }

    /// Whether the value is an interindustry value of SW1-SW2, a proprietary one, or invalid.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3: a value that is neither `6XXX` nor `9XXX` is invalid
    /// and so is any `60XX`; `61XX`, `62XX`, `63XX`, `64XX`, `65XX`, `66XX`, `68XX`, `69XX`,
    /// `6AXX` and `6CXX` are interindustry; `67XX`, `6BXX`, `6DXX`, `6EXX`, `6FXX` and `9XXX` are
    /// proprietary except `6700`, `6B00`, `6D00`, `6E00`, `6F00` and `9000`, which are
    /// interindustry. "Interindustry" is not "defined": the standard reserves any interindustry
    /// value it does not define (Table 5, Table 6).
    #[must_use]
    pub const fn validity(self) -> Validity {
        let (sw1, sw2) = (self.sw1(), self.sw2());
        match (sw1, sw2) {
            (0x61..=0x66 | 0x68 | 0x69 | 0x6A | 0x6C, _)
            | (0x67 | 0x6B | 0x6D | 0x6E | 0x6F | 0x90, 0x00) => Validity::Interindustry,
            (0x67 | 0x6B | 0x6D | 0x6E | 0x6F | 0x90..=0x9F, _) => Validity::Proprietary,
            _ => Validity::Invalid,
        }
    }

    /// Classifies the status word, first match wins:
    ///
    /// | Status word | Class |
    /// |---|---|
    /// | `9000` | [`StatusClass::Success`] |
    /// | `61xx` | [`StatusClass::MoreData`] |
    /// | `63Cx` | [`StatusClass::Counter`] |
    /// | `62xx`, `63xx` | [`StatusClass::Warning`] |
    /// | `64xx`..=`66xx` | [`StatusClass::ExecutionError`] |
    /// | `6Cxx` | [`StatusClass::WrongLength`] |
    /// | `67xx`..=`6Fxx` | [`StatusClass::CheckingError`] |
    /// | anything else | [`StatusClass::Unclassified`] |
    ///
    /// Source: `9000`, `61xx` and `63Cx` appear in SP 800-73-5 Part 2 §3.1.2 and §3.2.1 (`61 xx`
    /// "SW2 encodes the number of response data bytes still available"; `63 CX` "X indicates
    /// the number of further allowed retries"). The grouping `64xx` to `66xx` as execution errors
    /// and `67xx` to `6Fxx` as checking errors is ISO/IEC 7816-4:2005 §5.1.3, Figure 1. The meaning
    /// of `6Cxx` is ISO/IEC 7816-4:2005 §5.1.3 (Table 5; SW2 is the exact number of available bytes, a short Le) and
    /// ISO/IEC 7816-3:2006 §12.2.3 (T=0 case 2S.3, where `00` means 256); SP 800-73-5 Part 2 never
    /// uses `6Cxx`. `62xx`/`63xx` as warnings and `63Cx` as a counter are ISO/IEC 7816-4:2005 §5.1.3 (Tables 5 and 6).
    #[must_use]
    pub const fn class(self) -> StatusClass {
        let (sw1, sw2) = (self.sw1(), self.sw2());
        match (sw1, sw2) {
            (0x90, 0x00) => StatusClass::Success,
            (0x61, available) => StatusClass::MoreData { available },
            (0x63, c) if c & 0xF0 == 0xC0 => StatusClass::Counter {
                remaining: c & 0x0F,
            },
            (0x62 | 0x63, _) => StatusClass::Warning { sw1, sw2 },
            (0x64..=0x66, _) => StatusClass::ExecutionError { sw1, sw2 },
            (0x6C, exact_le) => StatusClass::WrongLength { exact_le },
            (0x67..=0x6F, _) => StatusClass::CheckingError { sw1, sw2 },
            _ => StatusClass::Unclassified { sw1, sw2 },
        }
    }
}

impl From<u16> for StatusWord {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<StatusWord> for u16 {
    fn from(sw: StatusWord) -> Self {
        sw.0
    }
}

impl fmt::Display for StatusWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04X}", self.0)
    }
}

/// How a status word is placed by ISO/IEC 7816-4:2005 §5.1.3; see [`StatusWord::validity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validity {
    /// An interindustry value.
    Interindustry,
    /// A proprietary value.
    Proprietary,
    /// Not a status word: not `6XXX` or `9XXX`, or `60XX`.
    Invalid,
}

/// The generic ISO reading of a [`StatusWord`]; see [`StatusWord::class`] for the table.
///
/// Source: see [`StatusWord::class`]; every grouping is ISO/IEC 7816-4:2005 §5.1.3, Figure 1 and
/// Table 5 (later editions of 7816-4 exist and the current one is not recorded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusClass {
    /// `9000`: normal processing.
    Success,
    /// `61xx`: normal processing, `available` further response bytes can be fetched with GET
    /// RESPONSE. The raw SW2 is kept: `0` means 256 or more, and the raw value is exactly the Le
    /// to put in the GET RESPONSE command.
    ///
    /// Source: SP 800-73-5 Part 2 §3.1.2 and Appendix A.4.1 (`61 xx`, "xx indicates the number of
    /// bytes remaining"); Appendix A.6 Table 25 (`61 00`: "at least 256 bytes" remain).
    MoreData {
        /// SW2 as received.
        available: u8,
    },
    /// `62xx` or `63xx` other than `63Cx`: warning. ISO distinguishes the two by whether
    /// non-volatile memory is unchanged (62) or changed (63).
    ///
    /// Source: SP 800-73-5 Part 2 §3.2.1 (`63 00` "Verification failed"); the grouping is
    /// ISO/IEC 7816-4:2005 §5.1.3 (Table 5: `62` memory unchanged, `63` memory changed; Table 6 lists `63Cx` as
    /// a counter from 0 to 15). The standard prohibits warnings in the response to a command that
    /// is not the last of a chain.
    Warning {
        /// First status byte, `62` or `63`.
        sw1: u8,
        /// Second status byte.
        sw2: u8,
    },
    /// `63Cx`: a counter; `remaining` is the low nibble `x`.
    ///
    /// Source: SP 800-73-5 Part 2 §3.2.1 (`63 CX`, "X indicates the number of further allowed
    /// retries"; example `63 C3` in Appendix A.6 Table 25). Whether the counter is retries is a PIV
    /// reading, here it is only the nibble.
    Counter {
        /// The low nibble of SW2.
        remaining: u8,
    },
    /// `64xx` to `66xx`: execution error (ISO: memory unchanged for 64 and 66, changed for 65;
    /// `66` is "security-related issues").
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Figure 1 and Table 5.
    ExecutionError {
        /// First status byte, `64` to `66`.
        sw1: u8,
        /// Second status byte.
        sw2: u8,
    },
    /// `6Cxx`: wrong Le; resend the command with Le equal to `exact_le` (raw SW2, `0` is 256).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3 (`6CXX`: process aborted, wrong Le, SW2 is the exact number of
    /// available bytes; the same command may be re-issued with SW2 as a short Le); ISO/IEC
    /// 7816-3:2006 §12.2.1 and §12.2.3 (T=0; the card should not use it for cases 1 and 3).
    /// SP 800-73-5 Part 2 never uses it; CCID 1.1 §7.3 shows `6C XX` in its T=0 sequences.
    WrongLength {
        /// SW2 as received.
        exact_le: u8,
    },
    /// `67xx` to `6Fxx` except `6Cxx`: checking error (wrong length, unsupported function,
    /// command not allowed, wrong parameters, wrong INS, wrong CLA, unknown error). The detail
    /// is in `sw1` and `sw2`.
    ///
    /// Source: SP 800-73-5 Part 2 uses `6982`, `6983`, `6A80`, `6A81`, `6A82`, `6A86` as command
    /// results (§3.1 to §3.3); the grouping is ISO/IEC 7816-4:2005 §5.1.3, Figure 1 (`67XX` to `6FXX`).
    CheckingError {
        /// First status byte, `67` to `6F`.
        sw1: u8,
        /// Second status byte.
        sw2: u8,
    },
    /// Any other value: `90xx` with SW2 not `00`, `60xx` and everything outside the `6x` and
    /// `9x` families. Carried raw. (`66xx` is an execution error; an earlier doc comment listed it
    /// here, contradicting the code and ISO/IEC 7816-4:2005 §5.1.3, Figure 1.)
    Unclassified {
        /// First status byte.
        sw1: u8,
        /// Second status byte.
        sw2: u8,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_is_checked_before_the_generic_63_warning() {
        assert_eq!(
            StatusWord(0x63C2).class(),
            StatusClass::Counter { remaining: 2 }
        );
        assert_eq!(
            StatusWord(0x6300).class(),
            StatusClass::Warning { sw1: 0x63, sw2: 0 }
        );
    }

    #[test]
    fn named_values_have_their_wire_form() {
        assert_eq!(StatusWord::WRONG_LENGTH.to_bytes(), [0x67, 0x00]);
        assert_eq!(
            StatusWord::LAST_COMMAND_OF_CHAIN_EXPECTED.to_bytes(),
            [0x68, 0x83]
        );
        assert_eq!(
            StatusWord::COMMAND_CHAINING_NOT_SUPPORTED.to_bytes(),
            [0x68, 0x84]
        );
        assert_eq!(StatusWord::WRONG_PARAMETERS_P1_P2.to_bytes(), [0x6B, 0x00]);
        assert_eq!(
            StatusWord::INSTRUCTION_NOT_SUPPORTED.to_bytes(),
            [0x6D, 0x00]
        );
        assert_eq!(StatusWord::CLASS_NOT_SUPPORTED.to_bytes(), [0x6E, 0x00]);
        assert_eq!(StatusWord::NO_PRECISE_DIAGNOSIS.to_bytes(), [0x6F, 0x00]);
    }

    #[test]
    fn sw1_and_sw2_split_big_endian() {
        let sw = StatusWord(0x1234);
        assert_eq!((sw.sw1(), sw.sw2()), (0x12, 0x34));
    }
}
