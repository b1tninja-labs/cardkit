//! The instruction byte INS: which interindustry command a value names.
//!
//! Source: ISO/IEC 7816-4:2005 §5.1.2, Table 4 ("Commands in the alphabetic order" and
//! "Commands in the numeric order"). In the extracted text the two halves interleave, so Table 4
//! was read with `pdftotext -raw` (reading order, one row per line) and the two halves were
//! compared command by command: they agree on every INS code, 39 commands and 51 codes, and on
//! every clause number except two, which are settled by the clause headings (see
//! [`Instruction::defined_in`]). Every code is also the INS value printed in the command's own
//! clause for the commands of clause 7.
//!
//! Table 4 describes "the interindustry class". In the proprietary class an INS value means
//! whatever the application-context says, so use [`Instruction::for_command`] when the class
//! byte is at hand.

use crate::Class;

/// Where ISO/IEC 7816 specifies a command.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2, Table 4, column "See".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefinedIn {
    /// A clause of ISO/IEC 7816-4:2005 (clause 7).
    Part4(&'static str),
    /// ISO/IEC 7816-7 (structured card query language).
    Part7,
    /// ISO/IEC 7816-8 (security operations).
    Part8,
    /// ISO/IEC 7816-9 (card management).
    Part9,
}

/// What an INS value is, in the interindustry class.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2: "the values '6X' and '9X' are invalid", and "any valid INS
/// code not defined in ISO/IEC 7816 is reserved for future use by ISO/IEC JTC 1/SC 17".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsKind {
    /// A value of Table 4.
    Defined(Instruction),
    /// A valid value that Table 4 does not list: reserved for future use.
    Reserved,
    /// `6X` or `9X`.
    Invalid,
}

/// The interindustry commands of ISO/IEC 7816, one variant per row of Table 4.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2, Table 4. The variant names are the command names of the
/// table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Instruction {
    /// ACTIVATE FILE (ISO/IEC 7816-9).
    ActivateFile,
    /// APPEND RECORD.
    AppendRecord,
    /// CHANGE REFERENCE DATA.
    ChangeReferenceData,
    /// CREATE FILE (ISO/IEC 7816-9).
    CreateFile,
    /// DEACTIVATE FILE (ISO/IEC 7816-9).
    DeactivateFile,
    /// DELETE FILE (ISO/IEC 7816-9).
    DeleteFile,
    /// DISABLE VERIFICATION REQUIREMENT.
    DisableVerificationRequirement,
    /// ENABLE VERIFICATION REQUIREMENT.
    EnableVerificationRequirement,
    /// ENVELOPE.
    Envelope,
    /// ERASE BINARY.
    EraseBinary,
    /// ERASE RECORD (S).
    EraseRecord,
    /// EXTERNAL (/ MUTUAL) AUTHENTICATE.
    ExternalAuthenticate,
    /// GENERAL AUTHENTICATE.
    GeneralAuthenticate,
    /// GENERATE ASYMMETRIC KEY PAIR (ISO/IEC 7816-8).
    GenerateAsymmetricKeyPair,
    /// GET CHALLENGE.
    GetChallenge,
    /// GET DATA.
    GetData,
    /// GET RESPONSE.
    GetResponse,
    /// INTERNAL AUTHENTICATE.
    InternalAuthenticate,
    /// MANAGE CHANNEL.
    ManageChannel,
    /// MANAGE SECURITY ENVIRONMENT.
    ManageSecurityEnvironment,
    /// PERFORM SCQL OPERATION (ISO/IEC 7816-7).
    PerformScqlOperation,
    /// PERFORM SECURITY OPERATION (ISO/IEC 7816-8).
    PerformSecurityOperation,
    /// PERFORM TRANSACTION OPERATION (ISO/IEC 7816-7).
    PerformTransactionOperation,
    /// PERFORM USER OPERATION (ISO/IEC 7816-7).
    PerformUserOperation,
    /// PUT DATA.
    PutData,
    /// READ BINARY.
    ReadBinary,
    /// READ RECORD (S).
    ReadRecord,
    /// RESET RETRY COUNTER.
    ResetRetryCounter,
    /// SEARCH BINARY.
    SearchBinary,
    /// SEARCH RECORD.
    SearchRecord,
    /// SELECT.
    Select,
    /// TERMINATE CARD USAGE (ISO/IEC 7816-9).
    TerminateCardUsage,
    /// TERMINATE DF (ISO/IEC 7816-9).
    TerminateDf,
    /// TERMINATE EF (ISO/IEC 7816-9).
    TerminateEf,
    /// UPDATE BINARY.
    UpdateBinary,
    /// UPDATE RECORD.
    UpdateRecord,
    /// VERIFY.
    Verify,
    /// WRITE BINARY.
    WriteBinary,
    /// WRITE RECORD.
    WriteRecord,
}

impl Instruction {
    /// Every command of Table 4, in the alphabetic order of Table 4.1.
    pub const ALL: [Self; 39] = [
        Self::ActivateFile,
        Self::AppendRecord,
        Self::ChangeReferenceData,
        Self::CreateFile,
        Self::DeactivateFile,
        Self::DeleteFile,
        Self::DisableVerificationRequirement,
        Self::EnableVerificationRequirement,
        Self::Envelope,
        Self::EraseBinary,
        Self::EraseRecord,
        Self::ExternalAuthenticate,
        Self::GeneralAuthenticate,
        Self::GenerateAsymmetricKeyPair,
        Self::GetChallenge,
        Self::GetData,
        Self::GetResponse,
        Self::InternalAuthenticate,
        Self::ManageChannel,
        Self::ManageSecurityEnvironment,
        Self::PerformScqlOperation,
        Self::PerformSecurityOperation,
        Self::PerformTransactionOperation,
        Self::PerformUserOperation,
        Self::PutData,
        Self::ReadBinary,
        Self::ReadRecord,
        Self::ResetRetryCounter,
        Self::SearchBinary,
        Self::SearchRecord,
        Self::Select,
        Self::TerminateCardUsage,
        Self::TerminateDf,
        Self::TerminateEf,
        Self::UpdateBinary,
        Self::UpdateRecord,
        Self::Verify,
        Self::WriteBinary,
        Self::WriteRecord,
    ];

    /// The INS codes of the command: one value, or the even and the odd value of a pair (the odd
    /// one has BER-TLV data fields, see [`ins_data_is_ber_tlv`]).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.2, Table 4 (both halves).
    #[must_use]
    pub const fn ins_codes(self) -> &'static [u8] {
        match self {
            Self::ActivateFile => &[0x44],
            Self::AppendRecord => &[0xE2],
            Self::ChangeReferenceData => &[0x24],
            Self::CreateFile => &[0xE0],
            Self::DeactivateFile => &[0x04],
            Self::DeleteFile => &[0xE4],
            Self::DisableVerificationRequirement => &[0x26],
            Self::EnableVerificationRequirement => &[0x28],
            Self::Envelope => &[0xC2, 0xC3],
            Self::EraseBinary => &[0x0E, 0x0F],
            Self::EraseRecord => &[0x0C],
            Self::ExternalAuthenticate => &[0x82],
            Self::GeneralAuthenticate => &[0x86, 0x87],
            Self::GenerateAsymmetricKeyPair => &[0x46],
            Self::GetChallenge => &[0x84],
            Self::GetData => &[0xCA, 0xCB],
            Self::GetResponse => &[0xC0],
            Self::InternalAuthenticate => &[0x88],
            Self::ManageChannel => &[0x70],
            Self::ManageSecurityEnvironment => &[0x22],
            Self::PerformScqlOperation => &[0x10],
            Self::PerformSecurityOperation => &[0x2A],
            Self::PerformTransactionOperation => &[0x12],
            Self::PerformUserOperation => &[0x14],
            Self::PutData => &[0xDA, 0xDB],
            Self::ReadBinary => &[0xB0, 0xB1],
            Self::ReadRecord => &[0xB2, 0xB3],
            Self::ResetRetryCounter => &[0x2C],
            Self::SearchBinary => &[0xA0, 0xA1],
            Self::SearchRecord => &[0xA2],
            Self::Select => &[0xA4],
            Self::TerminateCardUsage => &[0xFE],
            Self::TerminateDf => &[0xE6],
            Self::TerminateEf => &[0xE8],
            Self::UpdateBinary => &[0xD6, 0xD7],
            Self::UpdateRecord => &[0xDC, 0xDD],
            Self::Verify => &[0x20, 0x21],
            Self::WriteBinary => &[0xD0, 0xD1],
            Self::WriteRecord => &[0xD2],
        }
    }

    /// Where the command is specified.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.2, Table 4, column "See". The two halves of the table
    /// disagree on two clause numbers: Table 4.1 gives APPEND RECORD as 7.3.7 and Table 4.2 as
    /// 7.3.6; Table 4.1 gives WRITE BINARY as 7.2.4 and Table 4.2 as 7.2.6. The headings of the
    /// clauses are "7.3.6 APPEND RECORD command" (7.3.7 is SEARCH RECORD) and "7.2.4 WRITE BINARY
    /// command" (7.2.6 is SEARCH BINARY), so 7.3.6 and 7.2.4 are used.
    #[must_use]
    pub const fn defined_in(self) -> DefinedIn {
        match self {
            Self::ActivateFile
            | Self::CreateFile
            | Self::DeactivateFile
            | Self::DeleteFile
            | Self::TerminateCardUsage
            | Self::TerminateDf
            | Self::TerminateEf => DefinedIn::Part9,
            Self::GenerateAsymmetricKeyPair | Self::PerformSecurityOperation => DefinedIn::Part8,
            Self::PerformScqlOperation
            | Self::PerformTransactionOperation
            | Self::PerformUserOperation => DefinedIn::Part7,
            Self::AppendRecord => DefinedIn::Part4("7.3.6"),
            Self::ChangeReferenceData => DefinedIn::Part4("7.5.7"),
            Self::DisableVerificationRequirement => DefinedIn::Part4("7.5.9"),
            Self::EnableVerificationRequirement => DefinedIn::Part4("7.5.8"),
            Self::Envelope => DefinedIn::Part4("7.6.2"),
            Self::EraseBinary => DefinedIn::Part4("7.2.7"),
            Self::EraseRecord => DefinedIn::Part4("7.3.8"),
            Self::ExternalAuthenticate => DefinedIn::Part4("7.5.4"),
            Self::GeneralAuthenticate => DefinedIn::Part4("7.5.5"),
            Self::GetChallenge => DefinedIn::Part4("7.5.3"),
            Self::GetData => DefinedIn::Part4("7.4.2"),
            Self::GetResponse => DefinedIn::Part4("7.6.1"),
            Self::InternalAuthenticate => DefinedIn::Part4("7.5.2"),
            Self::ManageChannel => DefinedIn::Part4("7.1.2"),
            Self::ManageSecurityEnvironment => DefinedIn::Part4("7.5.11"),
            Self::PutData => DefinedIn::Part4("7.4.3"),
            Self::ReadBinary => DefinedIn::Part4("7.2.3"),
            Self::ReadRecord => DefinedIn::Part4("7.3.3"),
            Self::ResetRetryCounter => DefinedIn::Part4("7.5.10"),
            Self::SearchBinary => DefinedIn::Part4("7.2.6"),
            Self::SearchRecord => DefinedIn::Part4("7.3.7"),
            Self::Select => DefinedIn::Part4("7.1.1"),
            Self::UpdateBinary => DefinedIn::Part4("7.2.5"),
            Self::UpdateRecord => DefinedIn::Part4("7.3.5"),
            Self::Verify => DefinedIn::Part4("7.5.6"),
            Self::WriteBinary => DefinedIn::Part4("7.2.4"),
            Self::WriteRecord => DefinedIn::Part4("7.3.4"),
        }
    }

    /// The command named by `ins` in the interindustry class, or `None` for a value Table 4 does
    /// not list (reserved or invalid; see [`ins_kind`]).
    #[must_use]
    pub const fn from_ins(ins: u8) -> Option<Self> {
        let mut i = 0;
        while i < Self::ALL.len() {
            let codes = Self::ALL[i].ins_codes();
            let mut j = 0;
            while j < codes.len() {
                if codes[j] == ins {
                    return Some(Self::ALL[i]);
                }
                j += 1;
            }
            i += 1;
        }
        None
    }

    /// The command named by a CLA INS pair: `None` unless the class byte is in an interindustry
    /// range ([`Class::is_interindustry`]) and `ins` is in Table 4.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.2 (Table 4 lists "the commands ... in the interindustry
    /// class"), §5.1.1 for the class ranges.
    #[must_use]
    pub const fn for_command(cla: u8, ins: u8) -> Option<Self> {
        if Class::decode(cla).is_interindustry() {
            Self::from_ins(ins)
        } else {
            None
        }
    }
}

/// Reads an INS value in the interindustry class.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2 and Table 4. `6X` and `9X` are invalid whatever the class
/// ([`ins_is_valid`](crate::ins_is_valid)).
#[must_use]
pub const fn ins_kind(ins: u8) -> InsKind {
    if !crate::ins_is_valid(ins) {
        return InsKind::Invalid;
    }
    match Instruction::from_ins(ins) {
        Some(instruction) => InsKind::Defined(instruction),
        None => InsKind::Reserved,
    }
}

/// Whether an odd INS value asks for BER-TLV data fields: bit 1 of INS.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2: "In the interindustry class, bit 1 of INS indicates a data
/// field format ... If bit 1 is set to 0 (even INS code), then no indication is provided. If bit 1
/// is set to 1 (odd INS code), then BER-TLV encoding (see 5.2.2) shall apply", with conditions for
/// chained commands and `61XX` answers that are not modelled here. Only meaningful in the
/// interindustry class; the function looks at the byte only.
#[must_use]
pub const fn ins_data_is_ber_tlv(ins: u8) -> bool {
    ins & 0x01 != 0
}
