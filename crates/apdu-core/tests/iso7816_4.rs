//! Class byte, status-word validity, ENVELOPE and the re-issue after `6Cxx`, against ISO/IEC
//! 7816-4:2005 §5.1.1, §5.1.2, §5.1.3, §7.6.1 and §7.6.2 (read through the `primarysource` ISO
//! collection). Every byte vector here is `constructed`: the standard prints bit tables and
//! no complete APDU for these commands.

use apdu_core::{
    CardCapabilities, ChannelSupport, Class, Command, ENVELOPE_INS_APDU, ENVELOPE_INS_BER_TLV,
    EnvelopeKind, EnvelopeSplitter, Error, Form, SecureMessaging, StatusWord, Validity,
    clear_chaining, envelope, ins_is_valid, reissue_with_exact_le, set_chaining,
    try_clear_chaining, try_set_chaining,
};

// ---- class byte (§5.1.1, Tables 2 and 3) ----

#[test]
fn table_2_first_interindustry_values() {
    use SecureMessaging as Sm;
    // (CLA, chaining, SM indication, channel): each bit group of Table 2 moved on its own.
    let rows = [
        (0x00, false, Sm::None, 0),
        (0x10, true, Sm::None, 0),
        (0x04, false, Sm::Proprietary, 0),
        (0x08, false, Sm::HeaderNotProcessed, 0),
        (0x0C, false, Sm::HeaderAuthenticated, 0),
        (0x1C, true, Sm::HeaderAuthenticated, 0),
        (0x01, false, Sm::None, 1),
        (0x03, false, Sm::None, 3),
        (0x1F, true, Sm::HeaderAuthenticated, 3),
    ];
    for (cla, chaining, secure_messaging, channel) in rows {
        assert_eq!(
            Class::decode(cla),
            Class::FirstInterindustry {
                chaining,
                secure_messaging,
                channel
            },
            "{cla:02X}"
        );
    }
}

#[test]
fn table_3_further_interindustry_values() {
    use SecureMessaging as Sm;
    // Bits 4 to 1 plus four are the channel; bit 6 is SM; bit 5 is chaining.
    let rows = [
        (0x40, false, Sm::None, 4),
        (0x41, false, Sm::None, 5),
        (0x4F, false, Sm::None, 19),
        (0x50, true, Sm::None, 4),
        (0x60, false, Sm::HeaderNotProcessed, 4),
        (0x7F, true, Sm::HeaderNotProcessed, 19),
    ];
    for (cla, chaining, secure_messaging, channel) in rows {
        assert_eq!(
            Class::decode(cla),
            Class::FurtherInterindustry {
                chaining,
                secure_messaging,
                channel
            },
            "{cla:02X}"
        );
    }
}

#[test]
fn reserved_proprietary_and_invalid_ranges() {
    for cla in 0x20..=0x3F {
        assert_eq!(Class::decode(cla), Class::Reserved(cla), "{cla:02X}");
    }
    for cla in 0x80..=0xFE {
        assert_eq!(Class::decode(cla), Class::Proprietary(cla), "{cla:02X}");
    }
    assert_eq!(Class::decode(0xFF), Class::Invalid);
}

#[test]
fn every_class_byte_round_trips() {
    for cla in 0..=255u8 {
        assert_eq!(Class::decode(cla).encode(), Some(cla), "{cla:02X}");
    }
}

#[test]
fn a_reserved_or_proprietary_byte_outside_its_own_range_does_not_encode() {
    // Encoding must not produce a byte that decodes as a different class.
    for b in 0..=255u8 {
        let reserved = Class::Reserved(b).encode();
        assert_eq!(
            reserved.is_some(),
            (0x20..=0x3F).contains(&b),
            "Reserved({b:02X})"
        );
        let proprietary = Class::Proprietary(b).encode();
        assert_eq!(
            proprietary.is_some(),
            (0x80..=0xFE).contains(&b),
            "Proprietary({b:02X})"
        );
        for c in [reserved, proprietary].into_iter().flatten() {
            assert_eq!(Class::decode(c).encode(), Some(c));
        }
    }
}

#[test]
fn a_field_out_of_range_does_not_encode() {
    use SecureMessaging as Sm;
    let first = |channel| Class::FirstInterindustry {
        chaining: false,
        secure_messaging: Sm::None,
        channel,
    };
    let further = |channel, secure_messaging| Class::FurtherInterindustry {
        chaining: false,
        secure_messaging,
        channel,
    };
    assert_eq!(first(3).encode(), Some(0x03));
    assert_eq!(first(4).encode(), None);
    assert_eq!(further(4, Sm::None).encode(), Some(0x40));
    assert_eq!(further(3, Sm::None).encode(), None);
    assert_eq!(further(19, Sm::None).encode(), Some(0x4F));
    assert_eq!(further(20, Sm::None).encode(), None);
    // Table 3 has no proprietary-format and no header-authenticated value.
    assert_eq!(further(4, Sm::Proprietary).encode(), None);
    assert_eq!(further(4, Sm::HeaderAuthenticated).encode(), None);
}

#[test]
fn accessors_read_chaining_and_channel_only_in_the_interindustry_ranges() {
    assert_eq!(Class::decode(0x1C).chaining(), Some(true));
    assert_eq!(Class::decode(0x4C).chaining(), Some(false));
    assert_eq!(Class::decode(0x4C).channel(), Some(16));
    assert_eq!(Class::decode(0x02).channel(), Some(2));
    for cla in [0x20, 0x30, 0x80, 0x90, 0xFF] {
        let class = Class::decode(cla);
        assert_eq!(
            (class.chaining(), class.channel()),
            (None, None),
            "{cla:02X}"
        );
        assert!(!class.is_interindustry());
    }
    assert!(Class::decode(0x00).is_interindustry() && Class::decode(0x7F).is_interindustry());
}

#[test]
fn checked_chaining_helpers_refuse_the_ranges_where_bit_5_is_not_a_flag() {
    assert_eq!(try_set_chaining(0x00), Some(0x10));
    assert_eq!(try_set_chaining(0x0C), Some(0x1C));
    assert_eq!(try_set_chaining(0x40), Some(0x50));
    assert_eq!(try_clear_chaining(0x1C), Some(0x0C));
    assert_eq!(try_clear_chaining(0x5F), Some(0x4F));
    for cla in [0x20, 0x3F, 0x80, 0x8C, 0xFE, 0xFF] {
        assert_eq!(try_set_chaining(cla), None, "{cla:02X}");
        assert_eq!(try_clear_chaining(cla), None, "{cla:02X}");
    }
    // Where they answer they agree with the plain bit operations; elsewhere only they refuse.
    for cla in 0..=255u8 {
        let interindustry = Class::decode(cla).is_interindustry();
        assert_eq!(try_set_chaining(cla).is_some(), interindustry);
        if interindustry {
            assert_eq!(try_set_chaining(cla), Some(set_chaining(cla)));
            assert_eq!(try_clear_chaining(cla), Some(clear_chaining(cla)));
        }
    }
}

#[test]
fn ins_6x_and_9x_are_invalid() {
    for ins in 0..=255u8 {
        let invalid = matches!(ins >> 4, 0x6 | 0x9);
        assert_eq!(ins_is_valid(ins), !invalid, "{ins:02X}");
    }
    // The commands this crate builds are valid.
    assert!(ins_is_valid(0xC0) && ins_is_valid(0xC2) && ins_is_valid(0xC3));
}

// ---- status words (§5.1.3) ----

#[test]
fn validity_follows_the_interindustry_and_proprietary_lists() {
    use Validity::{Interindustry as I, Invalid as X, Proprietary as P};
    let rows: &[(u16, Validity)] = &[
        (0x9000, I),
        (0x9001, P),
        (0x9FFF, P),
        (0x6100, I),
        (0x61FF, I),
        (0x6200, I),
        (0x6381, I),
        (0x6400, I),
        (0x6500, I),
        (0x6600, I),
        (0x6700, I),
        (0x6701, P),
        (0x6800, I),
        (0x6883, I),
        (0x6900, I),
        (0x6A82, I),
        (0x6B00, I),
        (0x6B01, P),
        (0x6C00, I),
        (0x6CFF, I),
        (0x6D00, I),
        (0x6D01, P),
        (0x6E00, I),
        (0x6E01, P),
        (0x6F00, I),
        (0x6FFF, P),
        // 60XX is invalid, and so is anything outside 6XXX and 9XXX.
        (0x6000, X),
        (0x60FF, X),
        (0x0000, X),
        (0x5900, X),
        (0x7000, X),
        (0x8FFF, X),
        (0xA000, X),
        (0xFFFF, X),
    ];
    for &(raw, expected) in rows {
        assert_eq!(StatusWord(raw).validity(), expected, "{raw:04X}");
    }
}

#[test]
fn the_named_status_words_are_in_the_interindustry_class_with_the_classification_they_have() {
    use apdu_core::StatusClass as C;
    for sw in [
        StatusWord::WRONG_LENGTH,
        StatusWord::LAST_COMMAND_OF_CHAIN_EXPECTED,
        StatusWord::COMMAND_CHAINING_NOT_SUPPORTED,
        StatusWord::WRONG_PARAMETERS_P1_P2,
        StatusWord::INSTRUCTION_NOT_SUPPORTED,
        StatusWord::CLASS_NOT_SUPPORTED,
        StatusWord::NO_PRECISE_DIAGNOSIS,
    ] {
        assert_eq!(sw.validity(), Validity::Interindustry, "{sw}");
        // Figure 1: every one of them is in 67XX to 6FXX, a checking error.
        assert!(matches!(sw.class(), C::CheckingError { .. }), "{sw}");
    }
    assert_eq!(StatusWord::INSTRUCTION_NOT_SUPPORTED, StatusWord(0x6D00));
    assert_eq!(StatusWord::CLASS_NOT_SUPPORTED, StatusWord(0x6E00));
    assert_eq!(
        StatusWord::LAST_COMMAND_OF_CHAIN_EXPECTED,
        StatusWord(0x6883)
    );
    assert_eq!(
        StatusWord::COMMAND_CHAINING_NOT_SUPPORTED,
        StatusWord(0x6884)
    );
}

// ---- GET RESPONSE and the 6Cxx re-issue (§5.1.3, §7.6.1) ----

#[test]
fn a_6c_answer_reissues_the_same_command_with_sw2_as_le() {
    // constructed: a case 2 READ BINARY (INS B0) that asked for too much.
    let sent = Command::new(0x00, 0xB0, 0x00, 0x00).with_le(256);
    let again = reissue_with_exact_le(sent, StatusWord(0x6C20)).unwrap();
    assert_eq!(again, Command::new(0x00, 0xB0, 0x00, 0x00).with_le(0x20));
    let mut buf = [0u8; 8];
    let n = again.encode_into(Form::Short, &mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x00, 0xB0, 0x00, 0x00, 0x20]);
    // SW2 00 is the short Le 00, 256 bytes.
    assert_eq!(
        reissue_with_exact_le(sent, StatusWord(0x6C00)).unwrap().le,
        Some(256)
    );
}

#[test]
fn only_6c_reissues() {
    let sent = Command::new(0x00, 0xB0, 0x00, 0x00).with_le(10);
    for sw in [
        0x9000, 0x6100, 0x6700, 0x6B00, 0x6D00, 0x6A82, 0x6300, 0x6200,
    ] {
        assert_eq!(
            reissue_with_exact_le(sent, StatusWord(sw)),
            None,
            "{sw:04X}"
        );
    }
}

#[test]
fn a_reissue_changes_only_le() {
    let data = [1u8, 2, 3];
    let sent = Command::new(0x10, 0xCB, 0x3F, 0xFF).with_data(&data);
    let again = reissue_with_exact_le(sent, StatusWord(0x6C07)).unwrap();
    assert_eq!(
        again,
        Command::new(0x10, 0xCB, 0x3F, 0xFF)
            .with_data(&data)
            .with_le(7)
    );
}

// ---- ENVELOPE (§7.6.2, Table 82) ----

#[test]
fn envelope_has_ins_c2_or_c3_and_p1_p2_zero() {
    assert_eq!(ENVELOPE_INS_APDU, 0xC2);
    assert_eq!(ENVELOPE_INS_BER_TLV, 0xC3);
    assert_eq!(EnvelopeKind::CommandApdu.ins(), 0xC2);
    assert_eq!(EnvelopeKind::BerTlv.ins(), 0xC3);
    let data = [0xDE, 0xAD, 0xBE];
    let mut buf = [0u8; 16];
    let n = envelope(0x00, EnvelopeKind::CommandApdu, &data)
        .encode_into(Form::Short, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x00, 0xC2, 0x00, 0x00, 0x03, 0xDE, 0xAD, 0xBE]);
    let n = envelope(0x00, EnvelopeKind::BerTlv, &data)
        .with_le(256)
        .encode_into(Form::Short, &mut buf)
        .unwrap();
    assert_eq!(
        &buf[..n],
        &[0x00, 0xC3, 0x00, 0x00, 0x03, 0xDE, 0xAD, 0xBE, 0x00]
    );
}

#[test]
fn envelope_without_data_has_no_lc() {
    let mut buf = [0u8; 8];
    let n = envelope(0x00, EnvelopeKind::CommandApdu, &[])
        .encode_into(Form::Short, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x00, 0xC2, 0x00, 0x00]);
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn segment_sizes(n: usize, len: Option<usize>) -> Vec<usize> {
    let data = payload(n);
    let split = match len {
        None => EnvelopeSplitter::new(0x00, EnvelopeKind::CommandApdu, &data).unwrap(),
        Some(l) => {
            EnvelopeSplitter::with_segment_len(0x00, EnvelopeKind::CommandApdu, &data, l).unwrap()
        }
    };
    let expected = split.len();
    let all: Vec<_> = split.collect();
    assert_eq!(all.len(), expected, "size_hint is exact");
    let joined: Vec<u8> = all.iter().flat_map(|c| c.data.iter().copied()).collect();
    assert_eq!(joined, data, "segments concatenate to the input");
    for c in &all {
        assert_eq!((c.cla, c.ins, c.p1, c.p2, c.le), (0x00, 0xC2, 0, 0, None));
    }
    all.iter().map(|c| c.data.len()).collect()
}

#[test]
fn the_splitter_cuts_at_255_bytes() {
    assert_eq!(segment_sizes(0, None), [0]);
    assert_eq!(segment_sizes(1, None), [1]);
    assert_eq!(segment_sizes(255, None), [255]);
    assert_eq!(segment_sizes(256, None), [255, 1]);
    assert_eq!(segment_sizes(510, None), [255, 255]);
    assert_eq!(segment_sizes(700, None), [255, 255, 190]);
}

#[test]
fn the_segment_length_is_configurable_within_1_to_255() {
    assert_eq!(segment_sizes(10, Some(4)), [4, 4, 2]);
    assert_eq!(segment_sizes(8, Some(4)), [4, 4]);
    for bad in [0, 256] {
        assert_eq!(
            EnvelopeSplitter::with_segment_len(0, EnvelopeKind::BerTlv, &[1], bad).err(),
            Some(Error::InvalidChunkLen { len: bad })
        );
    }
}

/// A 300-byte extended case 3E command, split into ENVELOPE segments and put back together.
#[test]
fn an_extended_command_survives_the_envelope_round_trip() {
    let body = payload(300);
    let cmd = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(&body);
    let mut wire = [0u8; 320];
    let n = cmd.encode_into(Form::Extended, &mut wire).unwrap();
    assert_eq!(&wire[4..7], &[0x00, 0x01, 0x2C], "extended Lc is 00 01 2C");

    let mut rebuilt = Vec::new();
    let mut count = 0;
    for env in EnvelopeSplitter::new(0x00, EnvelopeKind::CommandApdu, &wire[..n]).unwrap() {
        let mut seg = [0u8; 270];
        let m = env.encode_into(Form::Short, &mut seg).unwrap();
        let (parsed, form) = Command::parse(&seg[..m]).unwrap();
        assert_eq!((form, parsed.ins), (Form::Short, 0xC2));
        rebuilt.extend_from_slice(parsed.data);
        count += 1;
    }
    assert_eq!(count, 2, "307 bytes are 255 + 52");
    assert_eq!(rebuilt, &wire[..n]);
    assert_eq!(Command::parse(&rebuilt).unwrap().0, cmd);
}

// ---- historical bytes (§8.1.1) ----
// Every vector is `constructed`: the standard prints tables, no complete historical string.

use apdu_core::{Atr, Category, CompactObject, Historical, HistoricalError, ObjectKind};

#[test]
fn category_indicator_values() {
    assert_eq!(Category::from_byte(0x00), Category::StatusAtEnd);
    assert_eq!(Category::from_byte(0x10), Category::DirDataReference);
    assert_eq!(Category::from_byte(0x80), Category::CompactTlv);
    for b in 0x81..=0x8F {
        assert_eq!(Category::from_byte(b), Category::Reserved(b));
    }
    for b in [0x01, 0x0F, 0x11, 0x3B, 0x90, 0xFF] {
        assert_eq!(Category::from_byte(b), Category::Proprietary(b));
    }
}

#[test]
fn category_00_has_objects_then_a_three_byte_status_indicator() {
    // 00 | 31 C1 (card service data) | 73 11 22 C0 (three software function tables) | 00 90 00
    let bytes = [0x00, 0x31, 0xC1, 0x73, 0x11, 0x22, 0xC0, 0x00, 0x90, 0x00];
    let h = Historical::parse(&bytes).unwrap();
    assert_eq!(h.category(), Category::StatusAtEnd);
    let objects: Vec<_> = h.objects().map(Result::unwrap).collect();
    assert_eq!(
        objects,
        [
            CompactObject {
                header: 0x31,
                value: &[0xC1]
            },
            CompactObject {
                header: 0x73,
                value: &[0x11, 0x22, 0xC0]
            },
        ]
    );
    assert_eq!(objects[0].kind(), ObjectKind::CardServiceData);
    assert_eq!(objects[1].kind(), ObjectKind::CardCapabilities);
    let status = h.status_indicator().unwrap();
    assert_eq!(status.lcs, Some(0x00));
    assert_eq!(status.sw, Some(StatusWord::SUCCESS));
    let caps = h.card_capabilities().unwrap();
    assert!(caps.command_chaining() && caps.extended_lc_and_le());
}

#[test]
fn card_capabilities_bits_are_chaining_at_bit_8_and_extended_lengths_at_bit_7() {
    for (third, chaining, extended) in [
        (0x00, false, false),
        (0x80, true, false),
        (0x40, false, true),
    ] {
        let bytes = [0x80, 0x73, 0x00, 0x00, third];
        let caps = Historical::parse(&bytes)
            .unwrap()
            .card_capabilities()
            .unwrap();
        assert_eq!(
            (caps.command_chaining(), caps.extended_lc_and_le()),
            (chaining, extended),
            "{third:02X}"
        );
    }
    // '71' and '72' carry no third table.
    assert_eq!(
        Historical::parse(&[0x80, 0x72, 0x00, 0x00])
            .unwrap()
            .card_capabilities(),
        None
    );
}

#[test]
fn category_80_status_indicator_is_one_two_or_three_bytes() {
    let one = Historical::parse(&[0x80, 0x81, 0x03]).unwrap();
    let two = Historical::parse(&[0x80, 0x82, 0x6A, 0x82]).unwrap();
    let three = Historical::parse(&[0x80, 0x31, 0xC1, 0x83, 0x05, 0x90, 0x00]).unwrap();
    let s = one.status_indicator().unwrap();
    assert_eq!((s.lcs, s.sw), (Some(0x03), None));
    let s = two.status_indicator().unwrap();
    assert_eq!((s.lcs, s.sw), (None, Some(StatusWord(0x6A82))));
    let s = three.status_indicator().unwrap();
    assert_eq!((s.lcs, s.sw), (Some(0x05), Some(StatusWord::SUCCESS)));
    // A status object that is not last, or none at all, is not a status indicator.
    assert_eq!(
        Historical::parse(&[0x80, 0x81, 0x03, 0x31, 0xC1])
            .unwrap()
            .status_indicator(),
        None
    );
    assert_eq!(Historical::parse(&[0x80]).unwrap().status_indicator(), None);
}

#[test]
fn category_10_carries_the_dir_data_reference() {
    let h = Historical::parse(&[0x10, 0x7F]).unwrap();
    assert_eq!(h.dir_data_reference(), Some(0x7F));
    assert_eq!(h.objects().count(), 0);
    assert_eq!(
        Historical::parse(&[0x10]),
        Err(HistoricalError::DirDataReferenceMissing)
    );
}

#[test]
fn reserved_and_proprietary_categories_are_not_parsed() {
    for first in [0x81u8, 0x3B] {
        let bytes = [first, 0xFF, 0xFF, 0xFF];
        let h = Historical::parse(&bytes).unwrap();
        assert_eq!(h.objects().count(), 0);
        assert_eq!(h.status_indicator(), None);
    }
}

#[test]
fn malformed_historical_bytes_each_have_their_own_error() {
    assert_eq!(Historical::parse(&[]), Err(HistoricalError::Empty));
    // Category 00 with only two bytes after it: no room for the status indicator.
    assert_eq!(
        Historical::parse(&[0x00, 0x90, 0x00]),
        Err(HistoricalError::StatusIndicatorMissing)
    );
    // A bare category 00 and a status indicator is valid and has no objects.
    let bare = Historical::parse(&[0x00, 0x00, 0x90, 0x00]).unwrap();
    assert_eq!(bare.objects().count(), 0);
    // Compact header 73 announces three value bytes, one is there.
    assert_eq!(
        Historical::parse(&[0x80, 0x31, 0xC1, 0x73, 0x01]),
        Err(HistoricalError::TruncatedObject { offset: 2 })
    );
    // The object must end before the status indicator: 31 wants one byte, the indicator is not it.
    assert_eq!(
        Historical::parse(&[0x00, 0x31, 0x00, 0x90, 0x00]),
        Err(HistoricalError::TruncatedObject { offset: 0 })
    );
}

#[test]
fn compact_headers_name_their_data_elements() {
    let kind = |header| CompactObject { header, value: &[] }.kind();
    assert_eq!(kind(0x10), ObjectKind::CountryOrIssuer);
    assert_eq!(kind(0x2F), ObjectKind::CountryOrIssuer);
    assert_eq!(kind(0xF0), ObjectKind::ApplicationIdentifier);
    assert_eq!(kind(0xFF), ObjectKind::ApplicationIdentifier);
    assert_eq!(kind(0x31), ObjectKind::CardServiceData);
    assert_eq!(kind(0x42), ObjectKind::InitialAccessData);
    assert_eq!(kind(0x50), ObjectKind::CardIssuerData);
    assert_eq!(kind(0x6F), ObjectKind::PreIssuingData);
    assert_eq!(kind(0x71), ObjectKind::CardCapabilities);
    assert_eq!(kind(0x73), ObjectKind::CardCapabilities);
    assert_eq!(kind(0x81), ObjectKind::StatusIndicator);
    assert_eq!(kind(0x83), ObjectKind::StatusIndicator);
    assert_eq!(kind(0x74), ObjectKind::Other);
    assert_eq!(kind(0x30), ObjectKind::Other);
    assert_eq!(kind(0x84), ObjectKind::Other);
}

#[test]
fn historical_bytes_of_an_atr_parse() {
    // constructed ATR: TS 3B, T0 03 (no interface bytes, K = 3), historical 80 81 03.
    let atr = Atr::parse(&[0x3B, 0x03, 0x80, 0x81, 0x03]).unwrap();
    let h = Historical::parse(atr.historical_bytes()).unwrap();
    assert_eq!(h.category(), Category::CompactTlv);
    assert_eq!(h.status_indicator().unwrap().lcs, Some(0x03));
}

#[test]
fn every_6c_answer_is_a_wrong_length_with_its_sw2() {
    // Found by mutation M50: the classification table only had a few 6C rows, and a `6CFF`
    // excluded from the arm still passed. ISO/IEC 7816-4:2005 §5.1.3, Table 5 gives `6CXX` all 256.
    for sw2 in 0..=255u8 {
        assert_eq!(
            StatusWord::new(0x6C, sw2).class(),
            apdu_core::StatusClass::WrongLength { exact_le: sw2 },
            "6C{sw2:02X}"
        );
    }
}

/// §5.1.2: an unchained odd-INS data field is BER-TLV by itself, so a `C3` string longer than a segment goes
/// under command chaining (§5.1.1.1: bit 5 on every command but the last).
#[test]
fn a_long_data_object_is_split_under_command_chaining() {
    let data = payload(600);
    for (cla, chained) in [(0x00, 0x10), (0x41, 0x51)] {
        let got: Vec<_> = EnvelopeSplitter::new(cla, EnvelopeKind::BerTlv, &data)
            .unwrap()
            .map(|c| (c.cla, c.ins, c.data.len()))
            .collect();
        assert_eq!(
            got,
            [(chained, 0xC3, 255), (chained, 0xC3, 255), (cla, 0xC3, 90)]
        );
    }
    // A caller whose string is part of a longer chain sets the bit, and it stays on the last command.
    let got: Vec<_> = EnvelopeSplitter::new(0x10, EnvelopeKind::BerTlv, &data[..256])
        .unwrap()
        .map(|c| c.cla)
        .collect();
    assert_eq!(got, [0x10, 0x10]);
    // INS C2 is even: nothing is asked of a segment, and the CLA is the caller's on all of them.
    let got: Vec<_> = EnvelopeSplitter::new(0x00, EnvelopeKind::CommandApdu, &data)
        .unwrap()
        .map(|c| c.cla)
        .collect();
    assert_eq!(got, [0x00, 0x00, 0x00]);
}

#[test]
fn a_long_data_object_is_refused_where_there_is_no_chaining_bit() {
    let data = payload(256);
    for cla in [0x20, 0x80, 0xFF] {
        assert_eq!(
            EnvelopeSplitter::new(cla, EnvelopeKind::BerTlv, &data).err(),
            Some(Error::ChainingClass { cla })
        );
        assert_eq!(
            EnvelopeSplitter::with_segment_len(cla, EnvelopeKind::BerTlv, &data[..5], 4).err(),
            Some(Error::ChainingClass { cla })
        );
        // One command needs no chaining.
        let one: Vec<_> = EnvelopeSplitter::new(cla, EnvelopeKind::BerTlv, &data[..255])
            .unwrap()
            .map(|c| c.cla)
            .collect();
        assert_eq!(one, [cla]);
    }
}

#[test]
fn the_channel_bits_say_which_class_bytes_may_be_used() {
    // §5.1.1.2 and Table 88, over every third software function table.
    for third_table in 0..=255u8 {
        let assigned = third_table & 0x18 != 0;
        let number = third_table & 0x07;
        let expected = if !assigned || number == 0 {
            ChannelSupport::BasicOnly
        } else if number <= 3 {
            ChannelSupport::FirstInterindustry
        } else {
            ChannelSupport::FurtherInterindustry
        };
        let card = CardCapabilities { third_table };
        assert_eq!(card.channel_support(), expected, "{third_table:02X}");
    }
    for cla in [0x00, 0x10, 0x0C, 0x20, 0x80, 0xFF] {
        assert!(ChannelSupport::BasicOnly.allows(cla), "{cla:02X}");
    }
    assert!(!ChannelSupport::BasicOnly.allows(0x01));
    assert!(!ChannelSupport::BasicOnly.allows(0x40));
    assert!(ChannelSupport::FirstInterindustry.allows(0x03));
    assert!(!ChannelSupport::FirstInterindustry.allows(0x40));
    assert!(ChannelSupport::FurtherInterindustry.allows(0x4F));
}
