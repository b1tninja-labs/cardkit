//! Status words (Part 1 Table 7) and per-command sets (Part 2 §3).

use piv_model::{
    Command, ContactlessUse, SECURE_MESSAGING_STATUS, StatusKind, StatusPattern, StatusWord,
};

/// Vector 16: the families are from the standard (Part 1 Table 7); the sample values are constructed.
#[test]
fn status_families_and_63_00_versus_63_c0() {
    assert_eq!(StatusWord(0x9000).kind(), StatusKind::Success);
    assert_eq!(StatusWord(0x611F).kind(), StatusKind::MoreData(0x1F));
    assert_eq!(StatusWord(0x611F).more_available(), Some(0x1F));
    assert_eq!(StatusWord(0x63C0).kind(), StatusKind::RetriesLeft(0));
    assert_eq!(StatusWord(0x63C2).kind(), StatusKind::RetriesLeft(2));
    assert_eq!(StatusWord(0x63C2).retries_left(), Some(2));
    assert_eq!(StatusWord(0x63CF).retries_left(), Some(15));
    // 63 00 is "verification failed" with no count; it is not 63 C0.
    assert_eq!(StatusWord(0x6300).kind(), StatusKind::VerificationFailed);
    assert_eq!(StatusWord(0x6300).retries_left(), None);
    assert_ne!(StatusWord(0x6300).kind(), StatusKind::RetriesLeft(0));
    assert_eq!(StatusWord(0x9000).more_available(), None);
}

/// Vector 18, from the standard (Part 1 Table 7: one row for `6A 82`).
#[test]
fn every_table_7_row_has_its_own_kind() {
    let rows = [
        (0x6882, StatusKind::SecureMessagingNotSupported),
        (0x6982, StatusKind::SecurityStatusNotSatisfied),
        (0x6983, StatusKind::AuthenticationMethodBlocked),
        (0x6987, StatusKind::SmDataObjectsMissing),
        (0x6988, StatusKind::SmDataObjectsIncorrect),
        (0x6A80, StatusKind::IncorrectCommandData),
        (0x6A81, StatusKind::FunctionNotSupported),
        (0x6A82, StatusKind::NotFound),
        (0x6A84, StatusKind::NotEnoughMemory),
        (0x6A86, StatusKind::IncorrectP1P2),
        (0x6A88, StatusKind::ReferencedDataNotFound),
    ];
    for (w, k) in rows {
        assert_eq!(StatusWord(w).kind(), k, "{w:#06X}");
    }
    assert_eq!(StatusWord::NOT_FOUND, StatusWord(0x6A82));
    assert_eq!(StatusWord(0x6A83).kind(), StatusKind::Other);
    assert_eq!(StatusWord(0x6700).kind(), StatusKind::Other);
}

#[test]
fn status_word_byte_helpers() {
    let sw = StatusWord::from_bytes(0x69, 0x83);
    assert_eq!((sw.sw1(), sw.sw2()), (0x69, 0x83));
    assert_eq!(StatusWord::more_data(0x20), StatusWord(0x6120));
    assert_eq!(StatusWord::retries_left_word(3), StatusWord(0x63C3));
}

/// Vector 17, from the standard (the response table of each command in Part 2 §3).
#[test]
fn per_command_sets_differ() {
    let sw = StatusWord;
    assert!(Command::Select.allows(sw(0x6A82)));
    assert!(!Command::Select.allows(sw(0x6982)));
    assert!(Command::GetData.allows(sw(0x6A82)));
    assert!(Command::GetData.allows(sw(0x6982)));
    assert!(Command::GetData.allows(sw(0x6110)));
    assert!(Command::Verify.allows(sw(0x6983)));
    assert!(Command::Verify.allows(sw(0x6300)));
    assert!(Command::Verify.allows(sw(0x63C1)));
    assert!(Command::Verify.allows(sw(0x6A88)));
    assert!(!Command::PutData.allows(sw(0x6983)));
    assert!(Command::PutData.allows(sw(0x6A84)));
    assert!(Command::GenerateKeyPair.allows(sw(0x6A86)));
    assert!(Command::GenerateKeyPair.allows(sw(0x6A81)));
    assert!(Command::GeneralAuthenticate.allows(sw(0x6A86)));
    assert!(!Command::GeneralAuthenticate.allows(sw(0x6A81)));
    // RESET RETRY COUNTER has no 69 82 and no 63 00 (Part 2 §3.2.3).
    assert!(!Command::ResetRetryCounter.allows(sw(0x6982)));
    assert!(!Command::ResetRetryCounter.allows(sw(0x6300)));
    assert!(Command::ResetRetryCounter.allows(sw(0x63C0)));
    assert!(Command::ResetRetryCounter.allows(sw(0x6983)));
    // CHANGE REFERENCE DATA has 63 CX and no 63 00 or 6A 86.
    assert!(Command::ChangeReferenceData.allows(sw(0x63C2)));
    assert!(!Command::ChangeReferenceData.allows(sw(0x6300)));
    assert!(!Command::ChangeReferenceData.allows(sw(0x6A86)));
    // Key establishment has a narrower table than GENERAL AUTHENTICATE.
    assert!(Command::KeyEstablishment.allows(sw(0x6A80)));
    assert!(!Command::KeyEstablishment.allows(sw(0x6982)));
    assert!(Command::GeneralAuthenticate.allows(sw(0x6982)));
    // Nothing returns a code that is in no Table 7 row.
    for c in [
        Command::Select,
        Command::GetData,
        Command::Verify,
        Command::ChangeReferenceData,
        Command::ResetRetryCounter,
        Command::GeneralAuthenticate,
        Command::PutData,
        Command::GenerateKeyPair,
        Command::KeyEstablishment,
    ] {
        assert!(c.allows(StatusWord::OK));
        assert!(!c.allows(sw(0x6700)));
        for p in c.defined_status() {
            if let StatusPattern::Exact(w) = p {
                assert_ne!(w.kind(), StatusKind::Other, "{c:?} {w:?}");
            }
        }
    }
}

/// Part 2 §4.2.7.
#[test]
fn secure_messaging_status_set() {
    let allows = |w| {
        SECURE_MESSAGING_STATUS
            .iter()
            .any(|p| p.matches(StatusWord(w)))
    };
    for w in [0x6882, 0x6982, 0x6987, 0x6988, 0x9000] {
        assert!(allows(w), "{w:#06X}");
    }
    assert!(!allows(0x6A80));
    assert!(!allows(0x6983));
}

/// Part 2 Table 2: INS bytes of the eight commands.
#[test]
fn ins_bytes() {
    assert_eq!(Command::Select.ins(), 0xA4);
    assert_eq!(Command::GetData.ins(), 0xCB);
    assert_eq!(Command::Verify.ins(), 0x20);
    assert_eq!(Command::ChangeReferenceData.ins(), 0x24);
    assert_eq!(Command::ResetRetryCounter.ins(), 0x2C);
    assert_eq!(Command::GeneralAuthenticate.ins(), 0x87);
    assert_eq!(Command::PutData.ins(), 0xDB);
    assert_eq!(Command::GenerateKeyPair.ins(), 0x47);
    assert_eq!(Command::KeyEstablishment.ins(), 0x87);
}

/// Part 2 §3.1 to §3.3, "CLA" of each command syntax.
#[test]
fn cla_values() {
    assert_eq!(Command::Select.cla_values(), &[0x00]);
    assert_eq!(Command::GetData.cla_values(), &[0x00, 0x0C]);
    assert_eq!(Command::Verify.cla_values(), &[0x00, 0x10, 0x0C, 0x1C]);
    assert_eq!(Command::ChangeReferenceData.cla_values(), &[0x00, 0x0C]);
    assert_eq!(Command::ResetRetryCounter.cla_values(), &[0x00]);
    assert_eq!(
        Command::GeneralAuthenticate.cla_values(),
        &[0x00, 0x10, 0x0C, 0x1C]
    );
    assert_eq!(Command::PutData.cla_values(), &[0x00, 0x10]);
    assert_eq!(Command::GenerateKeyPair.cla_values(), &[0x00, 0x10]);
}

/// From the standard: Part 2 Table 2, "Contactless Interface" column, with the "No" rows answering `6A 81`
/// ("Function not supported") according to the paragraph under the table.
#[test]
fn contactless_availability_of_table_2() {
    use ContactlessUse::{No, SmOrVci, Vci, Yes, YesAfterVciForPinKeys};
    let rows = [
        (Command::Select, Yes),
        (Command::GetData, Yes),
        (Command::Verify, SmOrVci),
        (Command::ChangeReferenceData, Vci),
        (Command::ResetRetryCounter, No),
        (Command::GeneralAuthenticate, YesAfterVciForPinKeys),
        (Command::PutData, No),
        (Command::GenerateKeyPair, No),
    ];
    for (c, want) in rows {
        assert_eq!(c.contactless(), Some(want), "{c:?}");
    }
    // The key establishment protocol is not a row of Table 2.
    assert_eq!(Command::KeyEstablishment.contactless(), None);
    // The status the "No" rows answer with is in the sets of the commands that have one.
    assert_eq!(StatusWord::FUNCTION_NOT_SUPPORTED, StatusWord(0x6A81));
}
