//! Status words (SP 800-73-5 Part 1 Table 7).

/// A two-byte status word, SW1 in the high byte and SW2 in the low byte.
///
/// SP 800-73-5 Part 1 §5.6, Table 7. The constants below are the fixed rows of that table; the two
/// families `61 xx` and `63 CX` are built with [`StatusWord::more_data`] and
/// [`StatusWord::retries_left_word`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct StatusWord(pub u16);

impl StatusWord {
    /// `90 00`: successful execution.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const OK: StatusWord = StatusWord(0x9000);
    /// `63 00`: verification failed (no retry count given). Not the same as `63 C0`.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const VERIFICATION_FAILED: StatusWord = StatusWord(0x6300);
    /// `68 82`: secure messaging not supported.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7; Part 2 §4.2.7.
    pub const SM_NOT_SUPPORTED: StatusWord = StatusWord(0x6882);
    /// `69 82`: security status not satisfied.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const SECURITY_STATUS_NOT_SATISFIED: StatusWord = StatusWord(0x6982);
    /// `69 83`: authentication method blocked.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const AUTHENTICATION_METHOD_BLOCKED: StatusWord = StatusWord(0x6983);
    /// `69 87`: expected secure messaging data objects are missing.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7; Part 2 §4.2.7.
    pub const SM_DATA_OBJECTS_MISSING: StatusWord = StatusWord(0x6987);
    /// `69 88`: secure messaging data objects are incorrect.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7; Part 2 §4.2.7.
    pub const SM_DATA_OBJECTS_INCORRECT: StatusWord = StatusWord(0x6988);
    /// `6A 80`: incorrect parameter in command data field.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const INCORRECT_COMMAND_DATA: StatusWord = StatusWord(0x6A80);
    /// `6A 81`: function not supported.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const FUNCTION_NOT_SUPPORTED: StatusWord = StatusWord(0x6A81);
    /// `6A 82`: data object or application not found. One status word with two meanings: after SELECT
    /// it is "application not found" and after GET DATA it is "data object not found".
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7; Part 2 §3.1.1 and §3.1.2.
    pub const NOT_FOUND: StatusWord = StatusWord(0x6A82);
    /// `6A 84`: not enough memory.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const NOT_ENOUGH_MEMORY: StatusWord = StatusWord(0x6A84);
    /// `6A 86`: incorrect parameter in P1 or P2.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const INCORRECT_P1_P2: StatusWord = StatusWord(0x6A86);
    /// `6A 88`: referenced data or reference data (key reference) not found.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const REFERENCED_DATA_NOT_FOUND: StatusWord = StatusWord(0x6A88);

    /// The SW1 of `61 xx`: "successful execution where SW2 encodes the number of response data bytes
    /// still available".
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    pub const MORE_DATA_SW1: u8 = 0x61;

    /// A `61 xx` word with `xx` bytes still available.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    #[must_use]
    pub const fn more_data(available: u8) -> Self {
        Self(0x6100 | available as u16)
    }

    /// A `63 CX` word reporting `x` further retries (`x` is masked to four bits).
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    #[must_use]
    pub const fn retries_left_word(x: u8) -> Self {
        Self(0x63C0 | (x & 0x0F) as u16)
    }

    /// Builds a status word from SW1 and SW2.
    #[must_use]
    pub const fn from_bytes(sw1: u8, sw2: u8) -> Self {
        Self(((sw1 as u16) << 8) | sw2 as u16)
    }

    /// SW1.
    #[must_use]
    pub const fn sw1(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// SW2.
    #[must_use]
    pub const fn sw2(self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    /// For `61 xx`, the number of response bytes still available.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    #[must_use]
    pub const fn more_available(self) -> Option<u8> {
        if self.sw1() == Self::MORE_DATA_SW1 {
            Some(self.sw2())
        } else {
            None
        }
    }

    /// For `63 CX`, the number of further retries (or resets) `X`. `63 00` is not a retry count and
    /// returns `None`.
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7: "`63 CX`: Verification failed, X indicates the number of
    /// further allowed retries or resets".
    #[must_use]
    pub const fn retries_left(self) -> Option<u8> {
        if self.sw1() == 0x63 && self.sw2() & 0xF0 == 0xC0 {
            Some(self.sw2() & 0x0F)
        } else {
            None
        }
    }

    /// Classifies the word by Table 7. Words that are not in the table are [`StatusKind::Other`].
    ///
    /// SP 800-73-5 Part 1 §5.6, Table 7.
    #[must_use]
    pub const fn kind(self) -> StatusKind {
        if let Some(n) = self.more_available() {
            return StatusKind::MoreData(n);
        }
        if let Some(x) = self.retries_left() {
            return StatusKind::RetriesLeft(x);
        }
        match self.0 {
            0x9000 => StatusKind::Success,
            0x6300 => StatusKind::VerificationFailed,
            0x6882 => StatusKind::SecureMessagingNotSupported,
            0x6982 => StatusKind::SecurityStatusNotSatisfied,
            0x6983 => StatusKind::AuthenticationMethodBlocked,
            0x6987 => StatusKind::SmDataObjectsMissing,
            0x6988 => StatusKind::SmDataObjectsIncorrect,
            0x6A80 => StatusKind::IncorrectCommandData,
            0x6A81 => StatusKind::FunctionNotSupported,
            0x6A82 => StatusKind::NotFound,
            0x6A84 => StatusKind::NotEnoughMemory,
            0x6A86 => StatusKind::IncorrectP1P2,
            0x6A88 => StatusKind::ReferencedDataNotFound,
            _ => StatusKind::Other,
        }
    }
}

/// The meaning of a status word in Table 7.
///
/// SP 800-73-5 Part 1 §5.6, Table 7. `63 CX` is a family modelled as [`StatusKind::RetriesLeft`], not
/// as sixteen constants, and `6A 82` is one kind ([`StatusKind::NotFound`]) because the standard has one
/// row for it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum StatusKind {
    /// `90 00`.
    Success,
    /// `61 xx`: `xx` response bytes still available.
    MoreData(u8),
    /// `63 00`: verification failed, with no retry count.
    VerificationFailed,
    /// `63 CX`: verification (or change or reset) failed, `X` further retries or resets allowed.
    RetriesLeft(u8),
    /// `68 82`.
    SecureMessagingNotSupported,
    /// `69 82`.
    SecurityStatusNotSatisfied,
    /// `69 83`.
    AuthenticationMethodBlocked,
    /// `69 87`.
    SmDataObjectsMissing,
    /// `69 88`.
    SmDataObjectsIncorrect,
    /// `6A 80`.
    IncorrectCommandData,
    /// `6A 81`.
    FunctionNotSupported,
    /// `6A 82`: data object or application not found.
    NotFound,
    /// `6A 84`.
    NotEnoughMemory,
    /// `6A 86`.
    IncorrectP1P2,
    /// `6A 88`.
    ReferencedDataNotFound,
    /// Any word that is not a row of Table 7.
    Other,
}

/// One entry in the set of status words a command may return: an exact word or one of the two families.
///
/// SP 800-73-5 Part 2 §3.1 to §3.3 and §4 (the per-command response tables).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum StatusPattern {
    /// Exactly this word.
    Exact(StatusWord),
    /// Any `61 xx`.
    MoreData,
    /// Any `63 CX`.
    RetriesLeft,
}

impl StatusPattern {
    /// Whether `sw` matches this pattern.
    #[must_use]
    pub const fn matches(self, sw: StatusWord) -> bool {
        match self {
            Self::Exact(w) => w.0 == sw.0,
            Self::MoreData => sw.more_available().is_some(),
            Self::RetriesLeft => sw.retries_left().is_some(),
        }
    }
}

/// The status words of the secure messaging processing status: `68 82`, `69 82`, `69 87`, `69 88`
/// on failure, else `90 00`.
///
/// SP 800-73-5 Part 2 §4.2.7.
pub const SECURE_MESSAGING_STATUS: [StatusPattern; 5] = [
    StatusPattern::Exact(StatusWord::SM_NOT_SUPPORTED),
    StatusPattern::Exact(StatusWord::SECURITY_STATUS_NOT_SATISFIED),
    StatusPattern::Exact(StatusWord::SM_DATA_OBJECTS_MISSING),
    StatusPattern::Exact(StatusWord::SM_DATA_OBJECTS_INCORRECT),
    StatusPattern::Exact(StatusWord::OK),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip() {
        let sw = StatusWord::from_bytes(0x6A, 0x82);
        assert_eq!((sw.sw1(), sw.sw2()), (0x6A, 0x82));
        assert_eq!(sw, StatusWord::NOT_FOUND);
    }

    #[test]
    fn family_builders_agree_with_kind() {
        for x in 0..=0xFF_u8 {
            assert_eq!(
                StatusWord::more_data(x).kind(),
                StatusKind::MoreData(x),
                "61 {x:02X}"
            );
        }
        for x in 0..=0x0F_u8 {
            assert_eq!(
                StatusWord::retries_left_word(x).kind(),
                StatusKind::RetriesLeft(x)
            );
        }
    }

    #[test]
    fn unlisted_words_are_other() {
        assert_eq!(StatusWord(0x6700).kind(), StatusKind::Other);
        assert_eq!(StatusWord(0x63D0).kind(), StatusKind::Other);
        assert_eq!(StatusWord(0x63C0 - 1).kind(), StatusKind::Other);
    }
}
