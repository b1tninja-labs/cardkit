//! Table 4 (INS), Table 6 (specific SW1-SW2), the response-data rule under Table 5 and Tables 85
//! to 88 (historical bytes), against ISO/IEC 7816-4:2005 §5.1.2, §5.1.3 and §8.1.1.2, read from
//! the PDF with `pdftotext -raw`. The INS and status-word lists below are transcribed from the
//! numeric half of Table 4 and from Table 6 as the raw text prints them. Every byte vector is
//! `constructed`: the standard prints bit tables and no historical bytes of a card.

use apdu_core::{
    CardServiceData, DataCodingByte, DefinedIn, DirAtrAccess, ENVELOPE_INS_APDU,
    ENVELOPE_INS_BER_TLV, GET_RESPONSE_INS, Historical, InsKind, Instruction, MaxChannels,
    SelectionMethods, Specific, StatusClass, StatusWord, Validity, WriteBehaviour,
    ins_data_is_ber_tlv, ins_kind,
};

use Instruction as I;

// ---- Table 4 ----

/// Table 4.2, the numeric half: every INS code with its command and clause ("See").
#[rustfmt::skip]
const TABLE_4_2: [(u8, Instruction, DefinedIn); 51] = [
    (0x04, I::DeactivateFile, DefinedIn::Part9),
    (0x0C, I::EraseRecord, DefinedIn::Part4("7.3.8")),
    (0x0E, I::EraseBinary, DefinedIn::Part4("7.2.7")),
    (0x0F, I::EraseBinary, DefinedIn::Part4("7.2.7")),
    (0x10, I::PerformScqlOperation, DefinedIn::Part7),
    (0x12, I::PerformTransactionOperation, DefinedIn::Part7),
    (0x14, I::PerformUserOperation, DefinedIn::Part7),
    (0x20, I::Verify, DefinedIn::Part4("7.5.6")),
    (0x21, I::Verify, DefinedIn::Part4("7.5.6")),
    (0x22, I::ManageSecurityEnvironment, DefinedIn::Part4("7.5.11")),
    (0x24, I::ChangeReferenceData, DefinedIn::Part4("7.5.7")),
    (0x26, I::DisableVerificationRequirement, DefinedIn::Part4("7.5.9")),
    (0x28, I::EnableVerificationRequirement, DefinedIn::Part4("7.5.8")),
    (0x2A, I::PerformSecurityOperation, DefinedIn::Part8),
    (0x2C, I::ResetRetryCounter, DefinedIn::Part4("7.5.10")),
    (0x44, I::ActivateFile, DefinedIn::Part9),
    (0x46, I::GenerateAsymmetricKeyPair, DefinedIn::Part8),
    (0x70, I::ManageChannel, DefinedIn::Part4("7.1.2")),
    (0x82, I::ExternalAuthenticate, DefinedIn::Part4("7.5.4")),
    (0x84, I::GetChallenge, DefinedIn::Part4("7.5.3")),
    (0x86, I::GeneralAuthenticate, DefinedIn::Part4("7.5.5")),
    (0x87, I::GeneralAuthenticate, DefinedIn::Part4("7.5.5")),
    (0x88, I::InternalAuthenticate, DefinedIn::Part4("7.5.2")),
    (0xA0, I::SearchBinary, DefinedIn::Part4("7.2.6")),
    (0xA1, I::SearchBinary, DefinedIn::Part4("7.2.6")),
    (0xA2, I::SearchRecord, DefinedIn::Part4("7.3.7")),
    (0xA4, I::Select, DefinedIn::Part4("7.1.1")),
    (0xB0, I::ReadBinary, DefinedIn::Part4("7.2.3")),
    (0xB1, I::ReadBinary, DefinedIn::Part4("7.2.3")),
    (0xB2, I::ReadRecord, DefinedIn::Part4("7.3.3")),
    (0xB3, I::ReadRecord, DefinedIn::Part4("7.3.3")),
    (0xC0, I::GetResponse, DefinedIn::Part4("7.6.1")),
    (0xC2, I::Envelope, DefinedIn::Part4("7.6.2")),
    (0xC3, I::Envelope, DefinedIn::Part4("7.6.2")),
    (0xCA, I::GetData, DefinedIn::Part4("7.4.2")),
    (0xCB, I::GetData, DefinedIn::Part4("7.4.2")),
    (0xD0, I::WriteBinary, DefinedIn::Part4("7.2.4")),
    (0xD1, I::WriteBinary, DefinedIn::Part4("7.2.4")),
    (0xD2, I::WriteRecord, DefinedIn::Part4("7.3.4")),
    (0xD6, I::UpdateBinary, DefinedIn::Part4("7.2.5")),
    (0xD7, I::UpdateBinary, DefinedIn::Part4("7.2.5")),
    (0xDA, I::PutData, DefinedIn::Part4("7.4.3")),
    (0xDB, I::PutData, DefinedIn::Part4("7.4.3")),
    (0xDC, I::UpdateRecord, DefinedIn::Part4("7.3.5")),
    (0xDD, I::UpdateRecord, DefinedIn::Part4("7.3.5")),
    (0xE0, I::CreateFile, DefinedIn::Part9),
    (0xE2, I::AppendRecord, DefinedIn::Part4("7.3.6")),
    (0xE4, I::DeleteFile, DefinedIn::Part9),
    (0xE6, I::TerminateDf, DefinedIn::Part9),
    (0xE8, I::TerminateEf, DefinedIn::Part9),
    (0xFE, I::TerminateCardUsage, DefinedIn::Part9),
];

#[test]
fn table_4_names_every_listed_code_and_nothing_else() {
    for ins in 0..=255u8 {
        let listed = TABLE_4_2.iter().find(|row| row.0 == ins);
        let kind = ins_kind(ins);
        match listed {
            Some((_, instruction, _)) => {
                assert_eq!(kind, InsKind::Defined(*instruction), "{ins:02X}");
                assert_eq!(Instruction::from_ins(ins), Some(*instruction), "{ins:02X}");
            }
            None if matches!(ins >> 4, 0x6 | 0x9) => {
                assert_eq!(kind, InsKind::Invalid, "{ins:02X}");
            }
            None => assert_eq!(kind, InsKind::Reserved, "{ins:02X}"),
        }
    }
}

#[test]
fn table_4_clause_for_each_command_follows_the_clause_headings() {
    // The two halves of the table disagree on APPEND RECORD (7.3.7 / 7.3.6) and WRITE BINARY
    // (7.2.4 / 7.2.6); the clause headings settle them as 7.3.6 and 7.2.4.
    for (ins, instruction, clause) in TABLE_4_2 {
        assert_eq!(instruction.defined_in(), clause, "{ins:02X}");
        assert!(instruction.ins_codes().contains(&ins), "{ins:02X}");
    }
}

#[test]
fn table_4_has_39_commands_and_51_codes_each_code_in_one_command() {
    assert_eq!(Instruction::ALL.len(), 39);
    let mut codes = 0;
    for (i, a) in Instruction::ALL.iter().enumerate() {
        assert!(
            !Instruction::ALL[..i].contains(a),
            "{a:?} is listed twice in ALL"
        );
        let own = a.ins_codes();
        assert!(matches!(own.len(), 1 | 2));
        if own.len() == 2 {
            // The even and the odd value of a pair.
            assert_eq!(own[0] + 1, own[1], "{a:?}");
            assert_eq!(own[0] & 1, 0, "{a:?}");
        }
        codes += own.len();
    }
    assert_eq!(codes, 51);
    assert_eq!(codes, TABLE_4_2.len());
}

#[test]
fn a_command_is_named_only_in_an_interindustry_class() {
    assert_eq!(Instruction::for_command(0x00, 0xA4), Some(I::Select));
    assert_eq!(Instruction::for_command(0x0C, 0xA4), Some(I::Select));
    assert_eq!(Instruction::for_command(0x10, 0xC2), Some(I::Envelope));
    // Further interindustry: Table 3.
    assert_eq!(Instruction::for_command(0x41, 0xB0), Some(I::ReadBinary));
    // Proprietary class, reserved class, invalid class.
    assert_eq!(Instruction::for_command(0x80, 0xA4), None);
    assert_eq!(Instruction::for_command(0x20, 0xA4), None);
    assert_eq!(Instruction::for_command(0xFF, 0xA4), None);
    // Interindustry class, INS not in Table 4.
    assert_eq!(Instruction::for_command(0x00, 0x01), None);
}

#[test]
fn the_commands_built_elsewhere_in_the_crate_use_the_codes_of_table_4() {
    assert_eq!(
        Instruction::from_ins(GET_RESPONSE_INS),
        Some(I::GetResponse)
    );
    assert_eq!(Instruction::from_ins(ENVELOPE_INS_APDU), Some(I::Envelope));
    assert_eq!(
        Instruction::from_ins(ENVELOPE_INS_BER_TLV),
        Some(I::Envelope)
    );
}

#[test]
fn odd_ins_values_ask_for_ber_tlv_data_fields() {
    // §5.1.2: bit 1 of INS; even gives no indication, odd means BER-TLV.
    assert!(!ins_data_is_ber_tlv(0xB0) && ins_data_is_ber_tlv(0xB1));
    assert!(!ins_data_is_ber_tlv(0xCA) && ins_data_is_ber_tlv(0xCB));
    assert!(!ins_data_is_ber_tlv(0x20) && ins_data_is_ber_tlv(0x21));
    assert!(!ins_data_is_ber_tlv(0xC2) && ins_data_is_ber_tlv(0xC3));
    assert!(!ins_data_is_ber_tlv(0x00) && ins_data_is_ber_tlv(0xFF));
    // Every pair of Table 4 is an even value and the odd value after it.
    for instruction in Instruction::ALL {
        if let [even, odd] = *instruction.ins_codes() {
            assert!(!ins_data_is_ber_tlv(even) && ins_data_is_ber_tlv(odd));
        }
    }
}

// ---- Table 6 ----

/// Table 6 as `pdftotext -raw` prints it: the SW1-SW2 value (or its first value for a range) and
/// the row.
#[rustfmt::skip]
const TABLE_6: [(u16, Specific); 42] = [
    (0x6200, Specific::NoInformation62),
    (0x6281, Specific::PartOfReturnedDataCorrupted),
    (0x6282, Specific::EndOfFileOrRecordReached),
    (0x6283, Specific::SelectedFileDeactivated),
    (0x6284, Specific::FileControlInformationNotFormatted),
    (0x6285, Specific::SelectedFileInTerminationState),
    (0x6286, Specific::NoInputDataFromSensor),
    (0x6300, Specific::NoInformation63),
    (0x6381, Specific::FileFilledUpByLastWrite),
    (0x6400, Specific::ExecutionError),
    (0x6401, Specific::ImmediateResponseRequired),
    (0x6500, Specific::NoInformation65),
    (0x6581, Specific::MemoryFailure),
    (0x6800, Specific::NoInformation68),
    (0x6881, Specific::LogicalChannelNotSupported),
    (0x6882, Specific::SecureMessagingNotSupported),
    (0x6883, Specific::LastCommandOfChainExpected),
    (0x6884, Specific::CommandChainingNotSupported),
    (0x6900, Specific::NoInformation69),
    (0x6981, Specific::CommandIncompatibleWithFileStructure),
    (0x6982, Specific::SecurityStatusNotSatisfied),
    (0x6983, Specific::AuthenticationMethodBlocked),
    (0x6984, Specific::ReferenceDataNotUsable),
    (0x6985, Specific::ConditionsOfUseNotSatisfied),
    (0x6986, Specific::CommandNotAllowedNoCurrentEf),
    (0x6987, Specific::ExpectedSecureMessagingObjectsMissing),
    (0x6988, Specific::IncorrectSecureMessagingObjects),
    (0x6A00, Specific::NoInformation6A),
    (0x6A80, Specific::IncorrectParametersInDataField),
    (0x6A81, Specific::FunctionNotSupported),
    (0x6A82, Specific::FileOrApplicationNotFound),
    (0x6A83, Specific::RecordNotFound),
    (0x6A84, Specific::NotEnoughMemorySpaceInFile),
    (0x6A85, Specific::NcInconsistentWithTlvStructure),
    (0x6A86, Specific::IncorrectParametersP1P2),
    (0x6A87, Specific::NcInconsistentWithParametersP1P2),
    (0x6A88, Specific::ReferencedDataNotFound),
    (0x6A89, Specific::FileAlreadyExists),
    (0x6A8A, Specific::DfNameAlreadyExists),
    // Ranges, first value; the rest are tested separately.
    (0x6202, Specific::TriggeringByCard62(0x02)),
    (0x6402, Specific::TriggeringByCard64(0x02)),
    (0x63C0, Specific::Counter(0)),
];

#[test]
fn table_6_rows_read_as_the_raw_text_pairs_them() {
    for (value, row) in TABLE_6 {
        assert_eq!(StatusWord(value).specific(), Some(row), "{value:04X}");
        if let Some(sw) = row.status_word() {
            assert_eq!(sw, StatusWord(value), "{row:?}");
        }
    }
}

#[test]
fn table_6_lists_nothing_but_these_values() {
    let mut named = 0;
    for value in 0..=u16::MAX {
        let sw = StatusWord(value);
        if let Some(row) = sw.specific() {
            named += 1;
            // A fixed row gives its own value back; a range row stays in its block.
            match row.status_word() {
                Some(back) => assert_eq!(back, sw, "{value:04X}"),
                None => assert!(
                    matches!(
                        row,
                        Specific::TriggeringByCard62(_)
                            | Specific::TriggeringByCard64(_)
                            | Specific::Counter(_)
                    ),
                    "{value:04X}"
                ),
            }
        }
    }
    // 39 fixed rows, 6202 to 6280 and 6402 to 6480 (127 each), 63C0 to 63CF (16).
    assert_eq!(named, 39 + 127 + 127 + 16);
}

#[test]
fn table_6_ranges_and_reserved_neighbours() {
    assert_eq!(StatusWord(0x6201).specific(), None);
    assert_eq!(
        StatusWord(0x6280).specific(),
        Some(Specific::TriggeringByCard62(0x80))
    );
    assert_eq!(
        StatusWord(0x6480).specific(),
        Some(Specific::TriggeringByCard64(0x80))
    );
    assert_eq!(StatusWord(0x6287).specific(), None);
    assert_eq!(StatusWord(0x6382).specific(), None);
    assert_eq!(StatusWord(0x63BF).specific(), None);
    assert_eq!(StatusWord(0x63D0).specific(), None);
    assert_eq!(
        StatusWord(0x6402).specific(),
        Some(Specific::TriggeringByCard64(2))
    );
    assert_eq!(StatusWord(0x6481).specific(), None);
    assert_eq!(StatusWord(0x6501).specific(), None);
    assert_eq!(StatusWord(0x6885).specific(), None);
    assert_eq!(StatusWord(0x6989).specific(), None);
    assert_eq!(StatusWord(0x6A8B).specific(), None);
    // Table 5 values and other blocks are not Table 6 rows.
    for value in [
        0x9000, 0x6100, 0x6700, 0x6B00, 0x6C10, 0x6D00, 0x6E00, 0x6F00, 0x6000,
    ] {
        assert_eq!(StatusWord(value).specific(), None, "{value:04X}");
    }
}

#[test]
fn the_counter_row_carries_x() {
    for x in 0..16u8 {
        assert_eq!(
            StatusWord::new(0x63, 0xC0 | x).specific(),
            Some(Specific::Counter(x))
        );
    }
}

#[test]
fn the_named_status_words_agree_with_table_6() {
    assert_eq!(
        StatusWord::LAST_COMMAND_OF_CHAIN_EXPECTED.specific(),
        Some(Specific::LastCommandOfChainExpected)
    );
    assert_eq!(
        StatusWord::COMMAND_CHAINING_NOT_SUPPORTED.specific(),
        Some(Specific::CommandChainingNotSupported)
    );
}

#[test]
fn the_62_block_is_not_shifted_by_one_row() {
    // The layout text printed each meaning of this block one line above its code (so `6281` read
    // "end of file ..." and `6286` had none); the page's text runs pair them as below. This pins
    // the neighbours of the places where a shift would show.
    assert_eq!(
        StatusWord(0x6281).specific(),
        Some(Specific::PartOfReturnedDataCorrupted)
    );
    assert_eq!(
        StatusWord(0x6282).specific(),
        Some(Specific::EndOfFileOrRecordReached)
    );
    assert_eq!(
        StatusWord(0x6283).specific(),
        Some(Specific::SelectedFileDeactivated)
    );
    assert_eq!(
        StatusWord(0x6284).specific(),
        Some(Specific::FileControlInformationNotFormatted)
    );
    assert_eq!(
        StatusWord(0x6286).specific(),
        Some(Specific::NoInputDataFromSensor)
    );
}

// ---- the response data rule under Table 5 ----

#[test]
fn an_aborted_process_with_sw1_64_to_6f_has_no_response_data() {
    for sw1 in 0..=255u8 {
        for sw2 in [0x00, 0x01, 0x80, 0xFF] {
            let sw = StatusWord::new(sw1, sw2);
            assert_eq!(
                sw.response_data_allowed(),
                !(0x64..=0x6F).contains(&sw1),
                "{sw}"
            );
        }
    }
    // The edges and the neighbours that do carry data.
    assert!(StatusWord(0x9000).response_data_allowed());
    assert!(StatusWord(0x6100).response_data_allowed());
    assert!(StatusWord(0x6283).response_data_allowed());
    assert!(StatusWord(0x63C2).response_data_allowed());
    assert!(!StatusWord(0x6400).response_data_allowed());
    assert!(!StatusWord(0x6A82).response_data_allowed());
    assert!(!StatusWord(0x6CFF).response_data_allowed());
    assert!(!StatusWord(0x6F00).response_data_allowed());
}

// ---- Tables 85 to 88 ----

#[test]
fn table_88_command_chaining_and_extended_lengths() {
    use apdu_core::CardCapabilities as C;
    let c = |third_table| C { third_table };
    assert!(c(0x80).command_chaining() && !c(0x80).extended_lc_and_le());
    assert!(!c(0x40).command_chaining() && c(0x40).extended_lc_and_le());
    assert!(c(0x20).rfu_bit_set() && !c(0x40).rfu_bit_set());
}

#[test]
fn table_88_channel_assignment_is_bit_5_by_the_card_and_bit_4_by_the_interface_device() {
    use apdu_core::CardCapabilities as C;
    let a = |third_table| C { third_table }.channel_assignment();
    assert!(a(0x00).no_logical_channel());
    assert!(a(0x10).by_card && !a(0x10).by_interface_device && !a(0x10).no_logical_channel());
    assert!(!a(0x08).by_card && a(0x08).by_interface_device && !a(0x08).no_logical_channel());
    // Both set: the table does not define it; both flags are reported.
    assert!(a(0x18).by_card && a(0x18).by_interface_device);
    // Other bits do not leak in.
    assert!(a(0xE7).no_logical_channel());
}

#[test]
fn table_88_maximum_number_of_channels_is_4y_plus_2z_plus_t_plus_1() {
    use apdu_core::CardCapabilities as C;
    let m = |third_table| C { third_table }.max_channels();
    assert_eq!(m(0x00), MaxChannels::UpTo(1));
    assert_eq!(m(0x01), MaxChannels::UpTo(2));
    assert_eq!(m(0x02), MaxChannels::UpTo(3));
    assert_eq!(m(0x03), MaxChannels::UpTo(4));
    assert_eq!(m(0x04), MaxChannels::UpTo(5));
    assert_eq!(m(0x05), MaxChannels::UpTo(6));
    assert_eq!(m(0x06), MaxChannels::UpTo(7));
    assert_eq!(m(0x07), MaxChannels::EightOrMore);
    // The five bits above do not matter.
    assert_eq!(m(0xF8), MaxChannels::UpTo(1));
    assert_eq!(m(0xFF), MaxChannels::EightOrMore);
}

#[test]
fn table_87_data_coding_byte() {
    let d = DataCodingByte;
    assert!(d(0x80).tlv_efs_supported() && !d(0x7F).tlv_efs_supported());
    assert_eq!(d(0x00).write_behaviour(), WriteBehaviour::OneTime);
    assert_eq!(d(0x20).write_behaviour(), WriteBehaviour::Proprietary);
    assert_eq!(d(0x40).write_behaviour(), WriteBehaviour::Or);
    assert_eq!(d(0x60).write_behaviour(), WriteBehaviour::And);
    // 0001 = 2 quartets = one byte, the default value; up to 1111 = 32 768 quartets.
    assert_eq!(d(0x01).data_unit_quartets(), 2);
    assert_eq!(d(0x00).data_unit_quartets(), 1);
    assert_eq!(d(0x03).data_unit_quartets(), 8);
    assert_eq!(d(0x0F).data_unit_quartets(), 32_768);
    assert_eq!(d(0xF1).data_unit_quartets(), 2);
    assert!(d(0x10).ff_is_valid_tag_start() && !d(0xEF).ff_is_valid_tag_start());
}

#[test]
fn table_86_selection_methods_one_bit_each() {
    let s = SelectionMethods;
    assert!(s(0x80).by_full_df_name());
    assert!(s(0x40).by_partial_df_name());
    assert!(s(0x20).by_path());
    assert!(s(0x10).by_file_identifier());
    assert!(s(0x08).implicit_df_selection());
    assert!(s(0x04).short_ef_identifier());
    assert!(s(0x02).record_number());
    assert!(s(0x01).record_identifier());
    // And each bit sets only its own flag.
    for bit in 0..8 {
        let v = SelectionMethods(1 << bit);
        let flags = [
            v.by_full_df_name(),
            v.by_partial_df_name(),
            v.by_path(),
            v.by_file_identifier(),
            v.implicit_df_selection(),
            v.short_ef_identifier(),
            v.record_number(),
            v.record_identifier(),
        ];
        assert_eq!(flags.iter().filter(|f| **f).count(), 1, "bit {bit}");
        assert!(flags[7 - bit], "bit {bit}");
    }
}

#[test]
fn table_85_card_service_data() {
    let c = CardServiceData;
    assert!(c(0x80).select_by_full_df_name() && !c(0x80).select_by_partial_df_name());
    assert!(c(0x40).select_by_partial_df_name() && !c(0x40).select_by_full_df_name());
    assert!(c(0x20).ber_tlv_in_ef_dir() && !c(0x20).ber_tlv_in_ef_atr());
    assert!(c(0x10).ber_tlv_in_ef_atr() && !c(0x10).ber_tlv_in_ef_dir());
    assert!(c(0x01).card_without_mf() && !c(0x00).card_without_mf());
    // Bits 4 to 2: 100 READ BINARY, 000 READ RECORD (S), 010 GET DATA, others reserved.
    assert_eq!(c(0x08).dir_atr_access(), DirAtrAccess::ReadBinary);
    assert_eq!(c(0x00).dir_atr_access(), DirAtrAccess::ReadRecord);
    assert_eq!(c(0x04).dir_atr_access(), DirAtrAccess::GetData);
    assert_eq!(c(0x02).dir_atr_access(), DirAtrAccess::Reserved(1));
    assert_eq!(c(0x0E).dir_atr_access(), DirAtrAccess::Reserved(7));
    assert_eq!(c(0xF1).dir_atr_access(), DirAtrAccess::ReadRecord);
}

#[test]
fn the_tables_come_out_of_historical_bytes_by_header() {
    // constructed: category 80, card service data 31 (one byte), then capabilities of one, two
    // and three tables.
    let three = [0x80, 0x31, 0xC1, 0x73, 0xA5, 0x83, 0xD2];
    let h = Historical::parse(&three).unwrap();
    assert_eq!(h.card_service_data(), Some(CardServiceData(0xC1)));
    let t = h.capability_tables().unwrap();
    assert_eq!(t.selection_methods, SelectionMethods(0xA5));
    assert_eq!(t.data_coding, Some(DataCodingByte(0x83)));
    let third = t.capabilities.unwrap();
    assert_eq!(third.third_table, 0xD2);
    assert!(third.command_chaining() && third.extended_lc_and_le());
    assert!(third.channel_assignment().by_card);
    assert_eq!(third.max_channels(), MaxChannels::UpTo(3));
    assert_eq!(h.card_capabilities(), Some(third));

    let two = [0x80, 0x72, 0x10, 0x01];
    let t = Historical::parse(&two)
        .unwrap()
        .capability_tables()
        .unwrap();
    assert_eq!(t.selection_methods, SelectionMethods(0x10));
    assert_eq!(t.data_coding, Some(DataCodingByte(0x01)));
    assert_eq!(t.capabilities, None);

    let one = [0x80, 0x71, 0xFF];
    let t = Historical::parse(&one)
        .unwrap()
        .capability_tables()
        .unwrap();
    assert_eq!(t.selection_methods, SelectionMethods(0xFF));
    assert_eq!((t.data_coding, t.capabilities), (None, None));

    // No capabilities object, and no card service data.
    let none = [0x80, 0x52, 0xAA, 0xBB];
    let h = Historical::parse(&none).unwrap();
    assert_eq!(h.capability_tables(), None);
    assert_eq!(h.card_service_data(), None);
}

// ---- Table 5 and Figure 1 ----

/// Table 5 as `pdftotext -raw` prints it: each group's label, then its codes, then its meanings in the same order
/// (2 + 2 + 3 + 9 rows, equal counts per group). Typed here as (SW1, `Some(SW2)` for a row with a fixed SW2 or
/// `None` for `XX`, group, aborted by Figure 1 and the text below Table 5).
#[test]
fn table_5_rows_group_as_figure_1_and_the_raw_text() {
    use StatusClass as C;
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum G {
        Normal,
        Warning,
        Execution,
        Checking,
    }
    let rows: [(u8, Option<u8>, G); 16] = [
        (0x90, Some(0x00), G::Normal),
        (0x61, None, G::Normal),
        (0x62, None, G::Warning),
        (0x63, None, G::Warning),
        (0x64, None, G::Execution),
        (0x65, None, G::Execution),
        (0x66, None, G::Execution),
        (0x67, Some(0x00), G::Checking),
        (0x68, None, G::Checking),
        (0x69, None, G::Checking),
        (0x6A, None, G::Checking),
        (0x6B, Some(0x00), G::Checking),
        (0x6C, None, G::Checking),
        (0x6D, Some(0x00), G::Checking),
        (0x6E, Some(0x00), G::Checking),
        (0x6F, Some(0x00), G::Checking),
    ];
    let count = |g| rows.iter().filter(|r| r.2 == g).count();
    assert_eq!(
        [
            count(G::Normal),
            count(G::Warning),
            count(G::Execution),
            count(G::Checking)
        ],
        [2, 2, 3, 9]
    );
    for (sw1, fixed, group) in rows {
        let sw2s: &[u8] = match fixed {
            Some(v) => &[v][..],
            None => &[0x00, 0x7F, 0xFF],
        };
        for &sw2 in sw2s {
            let sw = StatusWord::new(sw1, sw2);
            let class = sw.class();
            let in_group = match group {
                G::Normal => matches!(class, C::Success | C::MoreData { .. }),
                G::Warning => matches!(class, C::Warning { .. } | C::Counter { .. }),
                G::Execution => matches!(class, C::ExecutionError { .. }),
                // 6C is the "wrong Le" row of the checking errors, with its own class
                G::Checking => matches!(class, C::CheckingError { .. } | C::WrongLength { .. }),
            };
            assert!(in_group, "{sw}: {class:?}");
            assert_eq!(sw.validity(), Validity::Interindustry, "{sw}");
            // "If the process is aborted with a value of SW1 from '64' to '6F', then the response data field
            // shall be absent": the execution and checking errors
            assert_eq!(
                sw.response_data_allowed(),
                matches!(group, G::Normal | G::Warning),
                "{sw}"
            );
        }
    }
    // a value outside every row of Table 5
    for sw in [0x6000u16, 0x6050, 0x7000, 0x9100, 0x0000] {
        let sw = StatusWord::from(sw);
        assert!(matches!(sw.class(), C::Unclassified { .. }), "{sw}");
    }
}
