//! The specific interindustry warning and error conditions of SW1-SW2.
//!
//! Source: ISO/IEC 7816-4:2005 §5.1.3, Table 6 ("Specific interindustry warning and error
//! conditions"). In the layout text of the page the meanings of the `62` block sit one line ahead
//! of their codes (the line for SW2 `86` has no meaning). Read with `pdftotext -raw` the rows come
//! out in order with eight codes and eight meanings, and the content stream of the page confirms
//! the pairing: each code and its meaning are one text run on one baseline (for example `'81'` and
//! "Part of returned data may be corrupted" at the same height, `'86'` and "No input data
//! available from a sensor on the card" at the same height). The other blocks agree in all three
//! readings.
//!
//! The note under the table says "Any other value of SW2 is reserved for future use", so a value
//! not listed here gives `None`. The general values `6700`, `6B00`, `6D00`, `6E00`, `6F00` are in
//! Table 5, not here (see [`StatusWord`] for the named ones).

use crate::StatusWord;

/// One row of Table 6, for the status words that have a specific meaning.
///
/// The "No information given" rows of the blocks `62`, `63`, `65`, `68`, `69` and `6A` are
/// separate variants because the meaning of the block differs (warning with memory unchanged or
/// changed, error, ...; see Table 5 and [`StatusWord::class`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Specific {
    /// `6200`: no information given (warning).
    NoInformation62,
    /// `6202` to `6280`: triggering by the card (§8.6.1).
    TriggeringByCard62(u8),
    /// `6281`: part of returned data may be corrupted.
    PartOfReturnedDataCorrupted,
    /// `6282`: end of file or record reached before reading Ne bytes.
    EndOfFileOrRecordReached,
    /// `6283`: selected file deactivated.
    SelectedFileDeactivated,
    /// `6284`: file control information not formatted according to §5.3.3.
    FileControlInformationNotFormatted,
    /// `6285`: selected file in termination state.
    SelectedFileInTerminationState,
    /// `6286`: no input data available from a sensor on the card.
    NoInputDataFromSensor,

    /// `6300`: no information given (warning).
    NoInformation63,
    /// `6381`: file filled up by the last write.
    FileFilledUpByLastWrite,
    /// `63CX`: counter from 0 to 15 encoded by `X` (exact meaning depending on the command).
    Counter(u8),

    /// `6400`: execution error.
    ExecutionError,
    /// `6401`: immediate response required by the card.
    ImmediateResponseRequired,
    /// `6402` to `6480`: triggering by the card (§8.6.1).
    TriggeringByCard64(u8),

    /// `6500`: no information given (error).
    NoInformation65,
    /// `6581`: memory failure.
    MemoryFailure,

    /// `6800`: no information given (error).
    NoInformation68,
    /// `6881`: logical channel not supported.
    LogicalChannelNotSupported,
    /// `6882`: secure messaging not supported.
    SecureMessagingNotSupported,
    /// `6883`: last command of the chain expected.
    LastCommandOfChainExpected,
    /// `6884`: command chaining not supported.
    CommandChainingNotSupported,

    /// `6900`: no information given (error).
    NoInformation69,
    /// `6981`: command incompatible with file structure.
    CommandIncompatibleWithFileStructure,
    /// `6982`: security status not satisfied.
    SecurityStatusNotSatisfied,
    /// `6983`: authentication method blocked.
    AuthenticationMethodBlocked,
    /// `6984`: reference data not usable.
    ReferenceDataNotUsable,
    /// `6985`: conditions of use not satisfied.
    ConditionsOfUseNotSatisfied,
    /// `6986`: command not allowed (no current EF).
    CommandNotAllowedNoCurrentEf,
    /// `6987`: expected secure messaging data objects missing.
    ExpectedSecureMessagingObjectsMissing,
    /// `6988`: incorrect secure messaging data objects.
    IncorrectSecureMessagingObjects,

    /// `6A00`: no information given (error).
    NoInformation6A,
    /// `6A80`: incorrect parameters in the command data field.
    IncorrectParametersInDataField,
    /// `6A81`: function not supported.
    FunctionNotSupported,
    /// `6A82`: file or application not found.
    FileOrApplicationNotFound,
    /// `6A83`: record not found.
    RecordNotFound,
    /// `6A84`: not enough memory space in the file.
    NotEnoughMemorySpaceInFile,
    /// `6A85`: Nc inconsistent with TLV structure.
    NcInconsistentWithTlvStructure,
    /// `6A86`: incorrect parameters P1-P2.
    IncorrectParametersP1P2,
    /// `6A87`: Nc inconsistent with parameters P1-P2.
    NcInconsistentWithParametersP1P2,
    /// `6A88`: referenced data or reference data not found (exact meaning depending on the
    /// command).
    ReferencedDataNotFound,
    /// `6A89`: file already exists.
    FileAlreadyExists,
    /// `6A8A`: DF name already exists.
    DfNameAlreadyExists,
}

impl Specific {
    /// The status word of a row that has one fixed value, or `None` for the three rows that cover
    /// a range (`TriggeringByCard62`, `TriggeringByCard64`, `Counter`).
    #[must_use]
    pub const fn status_word(self) -> Option<StatusWord> {
        let (sw1, sw2) = match self {
            Self::NoInformation62 => (0x62, 0x00),
            Self::PartOfReturnedDataCorrupted => (0x62, 0x81),
            Self::EndOfFileOrRecordReached => (0x62, 0x82),
            Self::SelectedFileDeactivated => (0x62, 0x83),
            Self::FileControlInformationNotFormatted => (0x62, 0x84),
            Self::SelectedFileInTerminationState => (0x62, 0x85),
            Self::NoInputDataFromSensor => (0x62, 0x86),
            Self::NoInformation63 => (0x63, 0x00),
            Self::FileFilledUpByLastWrite => (0x63, 0x81),
            Self::ExecutionError => (0x64, 0x00),
            Self::ImmediateResponseRequired => (0x64, 0x01),
            Self::NoInformation65 => (0x65, 0x00),
            Self::MemoryFailure => (0x65, 0x81),
            Self::NoInformation68 => (0x68, 0x00),
            Self::LogicalChannelNotSupported => (0x68, 0x81),
            Self::SecureMessagingNotSupported => (0x68, 0x82),
            Self::LastCommandOfChainExpected => (0x68, 0x83),
            Self::CommandChainingNotSupported => (0x68, 0x84),
            Self::NoInformation69 => (0x69, 0x00),
            Self::CommandIncompatibleWithFileStructure => (0x69, 0x81),
            Self::SecurityStatusNotSatisfied => (0x69, 0x82),
            Self::AuthenticationMethodBlocked => (0x69, 0x83),
            Self::ReferenceDataNotUsable => (0x69, 0x84),
            Self::ConditionsOfUseNotSatisfied => (0x69, 0x85),
            Self::CommandNotAllowedNoCurrentEf => (0x69, 0x86),
            Self::ExpectedSecureMessagingObjectsMissing => (0x69, 0x87),
            Self::IncorrectSecureMessagingObjects => (0x69, 0x88),
            Self::NoInformation6A => (0x6A, 0x00),
            Self::IncorrectParametersInDataField => (0x6A, 0x80),
            Self::FunctionNotSupported => (0x6A, 0x81),
            Self::FileOrApplicationNotFound => (0x6A, 0x82),
            Self::RecordNotFound => (0x6A, 0x83),
            Self::NotEnoughMemorySpaceInFile => (0x6A, 0x84),
            Self::NcInconsistentWithTlvStructure => (0x6A, 0x85),
            Self::IncorrectParametersP1P2 => (0x6A, 0x86),
            Self::NcInconsistentWithParametersP1P2 => (0x6A, 0x87),
            Self::ReferencedDataNotFound => (0x6A, 0x88),
            Self::FileAlreadyExists => (0x6A, 0x89),
            Self::DfNameAlreadyExists => (0x6A, 0x8A),
            Self::TriggeringByCard62(_) | Self::TriggeringByCard64(_) | Self::Counter(_) => {
                return None;
            }
        };
        Some(StatusWord::new(sw1, sw2))
    }
}

impl StatusWord {
    /// The row of Table 6 this status word falls in, or `None` when Table 6 lists no such value
    /// ("any other value of SW2 is reserved for future use") or SW1 is not one of the blocks of
    /// the table (`62`, `63`, `64`, `65`, `68`, `69`, `6A`).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 6.
    #[must_use]
    pub const fn specific(self) -> Option<Specific> {
        let (sw1, sw2) = (self.sw1(), self.sw2());
        Some(match (sw1, sw2) {
            (0x62, 0x00) => Specific::NoInformation62,
            (0x62, 0x02..=0x80) => Specific::TriggeringByCard62(sw2),
            (0x62, 0x81) => Specific::PartOfReturnedDataCorrupted,
            (0x62, 0x82) => Specific::EndOfFileOrRecordReached,
            (0x62, 0x83) => Specific::SelectedFileDeactivated,
            (0x62, 0x84) => Specific::FileControlInformationNotFormatted,
            (0x62, 0x85) => Specific::SelectedFileInTerminationState,
            (0x62, 0x86) => Specific::NoInputDataFromSensor,
            (0x63, 0x00) => Specific::NoInformation63,
            (0x63, 0x81) => Specific::FileFilledUpByLastWrite,
            (0x63, 0xC0..=0xCF) => Specific::Counter(sw2 & 0x0F),
            (0x64, 0x00) => Specific::ExecutionError,
            (0x64, 0x01) => Specific::ImmediateResponseRequired,
            (0x64, 0x02..=0x80) => Specific::TriggeringByCard64(sw2),
            (0x65, 0x00) => Specific::NoInformation65,
            (0x65, 0x81) => Specific::MemoryFailure,
            (0x68, 0x00) => Specific::NoInformation68,
            (0x68, 0x81) => Specific::LogicalChannelNotSupported,
            (0x68, 0x82) => Specific::SecureMessagingNotSupported,
            (0x68, 0x83) => Specific::LastCommandOfChainExpected,
            (0x68, 0x84) => Specific::CommandChainingNotSupported,
            (0x69, 0x00) => Specific::NoInformation69,
            (0x69, 0x81) => Specific::CommandIncompatibleWithFileStructure,
            (0x69, 0x82) => Specific::SecurityStatusNotSatisfied,
            (0x69, 0x83) => Specific::AuthenticationMethodBlocked,
            (0x69, 0x84) => Specific::ReferenceDataNotUsable,
            (0x69, 0x85) => Specific::ConditionsOfUseNotSatisfied,
            (0x69, 0x86) => Specific::CommandNotAllowedNoCurrentEf,
            (0x69, 0x87) => Specific::ExpectedSecureMessagingObjectsMissing,
            (0x69, 0x88) => Specific::IncorrectSecureMessagingObjects,
            (0x6A, 0x00) => Specific::NoInformation6A,
            (0x6A, 0x80) => Specific::IncorrectParametersInDataField,
            (0x6A, 0x81) => Specific::FunctionNotSupported,
            (0x6A, 0x82) => Specific::FileOrApplicationNotFound,
            (0x6A, 0x83) => Specific::RecordNotFound,
            (0x6A, 0x84) => Specific::NotEnoughMemorySpaceInFile,
            (0x6A, 0x85) => Specific::NcInconsistentWithTlvStructure,
            (0x6A, 0x86) => Specific::IncorrectParametersP1P2,
            (0x6A, 0x87) => Specific::NcInconsistentWithParametersP1P2,
            (0x6A, 0x88) => Specific::ReferencedDataNotFound,
            (0x6A, 0x89) => Specific::FileAlreadyExists,
            (0x6A, 0x8A) => Specific::DfNameAlreadyExists,
            _ => return None,
        })
    }

    /// Whether a response to a command that ended with this status word may carry a response data
    /// field: false for SW1 `64` to `6F`.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3, under Table 5: "If the process is aborted with a value
    /// of SW1 from '64' to '6F', then the response data field shall be absent." This is a rule
    /// for the card; [`Response::parse`](crate::Response::parse) does not enforce it, so a caller
    /// that wants to flag a card that breaks it checks this against the data it received. `61XX`
    /// and `62XX`/`63XX` are not "aborted" in the sense of the table and may have data.
    #[must_use]
    pub const fn response_data_allowed(self) -> bool {
        !matches!(self.sw1(), 0x64..=0x6F)
    }
}
