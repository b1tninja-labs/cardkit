//! The card commands of SP 800-73-5 Part 2 and the status words each may return.

use crate::header;
use crate::status::{StatusPattern, StatusWord};

/// A PIV card command.
///
/// SP 800-73-5 Part 2 §3.1 to §3.3 (the eight commands of Table 2) and §4.1.8 (the key establishment
/// protocol, which is GENERAL AUTHENTICATE with key reference `04`). The enum is `non_exhaustive`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Command {
    /// SELECT, INS `A4` (Part 2 §3.1.1).
    Select,
    /// GET DATA, INS `CB` (Part 2 §3.1.2).
    GetData,
    /// VERIFY, INS `20` (Part 2 §3.2.1).
    Verify,
    /// CHANGE REFERENCE DATA, INS `24` (Part 2 §3.2.2).
    ChangeReferenceData,
    /// RESET RETRY COUNTER, INS `2C` (Part 2 §3.2.3).
    ResetRetryCounter,
    /// GENERAL AUTHENTICATE, INS `87` (Part 2 §3.2.4).
    GeneralAuthenticate,
    /// PUT DATA, INS `DB` (Part 2 §3.3.1).
    PutData,
    /// GENERATE ASYMMETRIC KEY PAIR, INS `47` (Part 2 §3.3.2).
    GenerateKeyPair,
    /// The secure messaging key establishment command: GENERAL AUTHENTICATE with P2 `04` and P1 `27`
    /// or `2E` (Part 2 §4.1.8). It has its own response table, narrower than that of §3.2.4.
    KeyEstablishment,
}

/// The "Contactless Interface" cell of Part 2 Table 2.
///
/// SP 800-73-5 Part 2 §3, Table 2, with Notes 1 and 2 under it. A command marked "No" gets `6A 81`
/// (Function not supported) on the contactless interface, though the card "may return a different status
/// word (e.g., '69 82') if the card command can be performed over the contactless interface in support of
/// card management".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ContactlessUse {
    /// "Yes".
    Yes,
    /// "No".
    No,
    /// "VCI": the command must be sent over a virtual contact interface.
    Vci,
    /// "SM or VCI (see Note 1)": the SM, OCC and pairing-code references alone can be submitted over
    /// secure messaging; all other key references need a VCI.
    SmOrVci,
    /// "Yes (See Note 2)": protocols with keys whose condition is "PIN" or "OCC" are used on the
    /// contactless interface only after a VCI is established.
    YesAfterVciForPinKeys,
}

const fn e(w: StatusWord) -> StatusPattern {
    StatusPattern::Exact(w)
}

const OK: StatusPattern = e(StatusWord::OK);
const NS: StatusPattern = e(StatusWord::SECURITY_STATUS_NOT_SATISFIED);
const BLOCKED: StatusPattern = e(StatusWord::AUTHENTICATION_METHOD_BLOCKED);
const DATA: StatusPattern = e(StatusWord::INCORRECT_COMMAND_DATA);
const UNSUPPORTED: StatusPattern = e(StatusWord::FUNCTION_NOT_SUPPORTED);
const P1P2: StatusPattern = e(StatusWord::INCORRECT_P1_P2);
const NOKEY: StatusPattern = e(StatusWord::REFERENCED_DATA_NOT_FOUND);

const SELECT_SW: [StatusPattern; 2] = [e(StatusWord::NOT_FOUND), OK];
const GET_DATA_SW: [StatusPattern; 4] = [StatusPattern::MoreData, NS, e(StatusWord::NOT_FOUND), OK];
const VERIFY_SW: [StatusPattern; 9] = [
    e(StatusWord::VERIFICATION_FAILED),
    StatusPattern::RetriesLeft,
    NS,
    BLOCKED,
    DATA,
    UNSUPPORTED,
    P1P2,
    NOKEY,
    OK,
];
const CHANGE_SW: [StatusPattern; 7] = [
    StatusPattern::RetriesLeft,
    NS,
    BLOCKED,
    DATA,
    UNSUPPORTED,
    NOKEY,
    OK,
];
const RESET_SW: [StatusPattern; 6] = [
    StatusPattern::RetriesLeft,
    BLOCKED,
    DATA,
    UNSUPPORTED,
    NOKEY,
    OK,
];
const GENERAL_AUTH_SW: [StatusPattern; 5] = [StatusPattern::MoreData, NS, DATA, P1P2, OK];
const PUT_DATA_SW: [StatusPattern; 4] = [NS, UNSUPPORTED, e(StatusWord::NOT_ENOUGH_MEMORY), OK];
const GENERATE_SW: [StatusPattern; 6] = [StatusPattern::MoreData, NS, DATA, UNSUPPORTED, P1P2, OK];
const KEY_ESTABLISHMENT_SW: [StatusPattern; 4] = [StatusPattern::MoreData, DATA, P1P2, OK];

impl Command {
    /// The instruction byte.
    ///
    /// SP 800-73-5 Part 2 §3.1 to §3.3 and §4.1.8.
    #[must_use]
    pub const fn ins(self) -> u8 {
        match self {
            Self::Select => header::INS_SELECT,
            Self::GetData => header::INS_GET_DATA,
            Self::Verify => header::INS_VERIFY,
            Self::ChangeReferenceData => header::INS_CHANGE_REFERENCE_DATA,
            Self::ResetRetryCounter => header::INS_RESET_RETRY_COUNTER,
            Self::GeneralAuthenticate | Self::KeyEstablishment => header::INS_GENERAL_AUTHENTICATE,
            Self::PutData => header::INS_PUT_DATA,
            Self::GenerateKeyPair => header::INS_GENERATE_KEY_PAIR,
        }
    }

    /// Whether the command is available on the contactless interface. `None` for
    /// [`Command::KeyEstablishment`], which is not a row of Table 2 (it is the GENERAL AUTHENTICATE row
    /// with key reference `04`). Every command is "Yes" on the contact interface.
    ///
    /// SP 800-73-5 Part 2 §3, Table 2, columns "Contact Interface" and "Contactless Interface", and
    /// Notes 1 and 2.
    #[must_use]
    pub const fn contactless(self) -> Option<ContactlessUse> {
        match self {
            Self::Select | Self::GetData => Some(ContactlessUse::Yes),
            Self::Verify => Some(ContactlessUse::SmOrVci),
            Self::ChangeReferenceData => Some(ContactlessUse::Vci),
            Self::ResetRetryCounter | Self::PutData | Self::GenerateKeyPair => {
                Some(ContactlessUse::No)
            }
            Self::GeneralAuthenticate => Some(ContactlessUse::YesAfterVciForPinKeys),
            Self::KeyEstablishment => None,
        }
    }

    /// The CLA values the command syntax allows: `00` alone for SELECT, RESET RETRY COUNTER and key
    /// establishment, `00` and `0C` (secure messaging) for GET DATA and CHANGE REFERENCE DATA, `00`,
    /// `10` (chaining), `0C` and `1C` for VERIFY and GENERAL AUTHENTICATE, `00` and `10` for PUT DATA
    /// and GENERATE ASYMMETRIC KEY PAIR.
    ///
    /// SP 800-73-5 Part 2 §3.1.1, §3.1.2, §3.2.1 to §3.2.4, §3.3.1, §3.3.2 and §4.1.8 (command syntax,
    /// "CLA").
    #[must_use]
    pub const fn cla_values(self) -> &'static [u8] {
        match self {
            Self::Select | Self::ResetRetryCounter | Self::KeyEstablishment => &[header::CLA_PLAIN],
            Self::GetData | Self::ChangeReferenceData => &[header::CLA_PLAIN, header::CLA_SM],
            Self::Verify | Self::GeneralAuthenticate => &[
                header::CLA_PLAIN,
                header::CLA_CHAINING,
                header::CLA_SM,
                header::CLA_SM_CHAINING,
            ],
            Self::PutData | Self::GenerateKeyPair => &[header::CLA_PLAIN, header::CLA_CHAINING],
        }
    }

    /// The status words the standard lists for this command. This is a subset of Part 1 Table 7; the
    /// meaning text of a word can differ per command (`6A 82` is "application not found" after SELECT
    /// and "data object not found" after GET DATA).
    ///
    /// SP 800-73-5 Part 2 §3.1.1 (SELECT), §3.1.2 (GET DATA), §3.2.1 (VERIFY), §3.2.2 (CHANGE
    /// REFERENCE DATA), §3.2.3 (RESET RETRY COUNTER), §3.2.4 (GENERAL AUTHENTICATE), §3.3.1 (PUT
    /// DATA), §3.3.2 (GENERATE ASYMMETRIC KEY PAIR) and §4.1.8 (key establishment). For the secure
    /// messaging status see [`crate::SECURE_MESSAGING_STATUS`].
    #[must_use]
    pub const fn defined_status(self) -> &'static [StatusPattern] {
        match self {
            Self::Select => &SELECT_SW,
            Self::GetData => &GET_DATA_SW,
            Self::Verify => &VERIFY_SW,
            Self::ChangeReferenceData => &CHANGE_SW,
            Self::ResetRetryCounter => &RESET_SW,
            Self::GeneralAuthenticate => &GENERAL_AUTH_SW,
            Self::PutData => &PUT_DATA_SW,
            Self::GenerateKeyPair => &GENERATE_SW,
            Self::KeyEstablishment => &KEY_ESTABLISHMENT_SW,
        }
    }

    /// Whether `sw` is in this command's response table.
    ///
    /// SP 800-73-5 Part 2 §3.1 to §3.3 and §4.1.8.
    #[must_use]
    pub const fn allows(self, sw: StatusWord) -> bool {
        let list = self.defined_status();
        let mut i = 0;
        while i < list.len() {
            if list[i].matches(sw) {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Command; 9] = [
        Command::Select,
        Command::GetData,
        Command::Verify,
        Command::ChangeReferenceData,
        Command::ResetRetryCounter,
        Command::GeneralAuthenticate,
        Command::PutData,
        Command::GenerateKeyPair,
        Command::KeyEstablishment,
    ];

    #[test]
    fn every_command_may_return_success() {
        for c in ALL {
            assert!(c.allows(StatusWord::OK), "{c:?}");
        }
    }

    #[test]
    fn every_command_cla_list_starts_with_plain() {
        for c in ALL {
            assert_eq!(c.cla_values()[0], 0x00, "{c:?}");
        }
    }
}
