//! The applet driven from `apdu-exchange` as the host peer, over an in-memory transport.
//!
//! Every command is built with `apdu-core` and sent by `exchange`; the applet sees only encoded bytes. The
//! expected byte strings are CONSTRUCTED from the command syntax of SP 800-73-5 Part 2 §3.1.1 and §3.1.2, not
//! taken from a device or from a worked example (Part 2 Appendix A has no SELECT or GET DATA trace of the
//! application property template or of the CHUID). The CHUID value used here is also constructed: 12 bytes
//! `C0..CB`, not a real FASC-N.

mod common;

use apdu_core::{Command, StatusWord};
use common::{CHUID_TAG_LIST, Card, get_data, select, send};
use piv_applet::{MAX_OBJECT_VALUE_LEN, MAX_RESPONSE_LEN, PivApplet};
use piv_model::{DataObject, PIV_AID, PIV_AID_TRUNCATED};

const CHUID_VALUE: [u8; 12] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB,
];

/// A card holding the constructed CHUID and an empty PIV Authentication certificate (`5FC105`).
fn card(empty: &[DataObject]) -> Card<'_> {
    Card {
        applet: PivApplet::new()
            .with_chuid(&CHUID_VALUE)
            .unwrap()
            .with_empty_objects(empty),
        sent: Vec::new(),
    }
}

const PIV_AUTH_CERT_TAG_LIST: [u8; 5] = [0x5C, 0x03, 0x5F, 0xC1, 0x05];

/// SP 800-73-5 Part 2 §3.1.1, Tables 3 and 4: `61 16 { 4F 0B AID, 79 07 { 4F 05 RID } }`. The inner `4F` value
/// is the unverified choice recorded in the ROADMAP.
const APT: [u8; 24] = [
    0x61, 0x16, 0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x79,
    0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08,
];

#[test]
fn select_by_full_aid_returns_the_application_property_template() {
    let mut c = card(&[]);
    let (data, sw) = send(&mut c, &select(&PIV_AID));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data, APT);
    assert!(c.applet.is_selected());
    // The bytes on the wire: 00 A4 04 00 0B <AID> 00
    let mut want = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    want.extend_from_slice(&PIV_AID);
    want.push(0x00);
    assert_eq!(c.sent, vec![want]);
}

#[test]
fn select_by_the_right_truncated_aid_returns_the_complete_aid() {
    let mut c = card(&[]);
    let (data, sw) = send(&mut c, &select(&PIV_AID_TRUNCATED));
    assert_eq!(sw, StatusWord::SUCCESS);
    // Part 2 §3.1.1: the complete AID, with the version, is returned either way.
    assert_eq!(data, APT);
}

#[test]
fn select_of_another_aid_is_6a82_and_changes_nothing() {
    let mut c = card(&[]);
    let (_, sw) = send(
        &mut c,
        &select(&[0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x20]),
    );
    assert_eq!(sw, StatusWord(0x6A82));
    assert!(
        !c.applet.is_selected(),
        "never selected, still not selected"
    );

    send(&mut c, &select(&PIV_AID));
    let (_, sw) = send(&mut c, &select(&[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]));
    assert_eq!(sw, StatusWord(0x6A82));
    assert!(c.applet.is_selected(), "Part 2 §3.1.1: PIV stays selected");
    let (_, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS, "the selection survived");
}

#[test]
fn get_data_chuid_is_tag_53_around_the_value() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    let (data, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS);
    let mut want = vec![0x53, 12];
    want.extend_from_slice(&CHUID_VALUE);
    assert_eq!(data, want);
    // The command bytes of §3.1.2 with footnote 6: 00 CB 3F FF 05 5C 03 5F C1 02 00
    assert_eq!(
        c.sent[1],
        [
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00
        ]
    );
}

#[test]
fn get_data_of_an_empty_object_is_53_00() {
    let mut c = card(&[DataObject::PivAuthCert]);
    send(&mut c, &select(&PIV_AID));
    let (data, sw) = send(&mut c, &get_data(&PIV_AUTH_CERT_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data, [0x53, 0x00]);
    assert_eq!(data, piv_model::EMPTY_DATA_OBJECT);
}

#[test]
fn a_long_value_uses_the_81_length_form() {
    // Constructed: each byte is its position, so a short or shifted copy shows.
    let value: Vec<u8> = (0..250).collect();
    let mut c = Card {
        applet: PivApplet::new().with_chuid(&value).unwrap(),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    let (data, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(&data[..3], [0x53, 0x81, 250]);
    assert_eq!(data[3..], value[..]);
    assert!(data.len() + 2 <= MAX_RESPONSE_LEN);
}

#[test]
fn an_object_the_card_does_not_hold_is_6a82() {
    let mut c = card(&[DataObject::PivAuthCert]);
    send(&mut c, &select(&PIV_AID));
    // 5FC10A, the Digital Signature certificate: a real tag, not held.
    let (_, sw) = send(&mut c, &get_data(&[0x5C, 0x03, 0x5F, 0xC1, 0x0A]));
    assert_eq!(sw, StatusWord(0x6A82));
    // A tag that is no PIV object at all.
    let (_, sw) = send(&mut c, &get_data(&[0x5C, 0x03, 0x5F, 0xFF, 0xFF]));
    assert_eq!(sw, StatusWord(0x6A82));
}

#[test]
fn get_data_before_select_is_refused() {
    let mut c = card(&[]);
    let (_, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord(0x6A82));
}

#[test]
fn an_object_that_needs_the_pin_is_6982_even_when_held() {
    // Part 1 Table 2: the fingerprints are not readable without the PIN.
    assert_ne!(
        DataObject::Fingerprints.read_access().contact,
        piv_model::Access::Always
    );
    let mut c = card(&[DataObject::Fingerprints]);
    send(&mut c, &select(&PIV_AID));
    let tag = DataObject::Fingerprints.tag();
    let mut list = vec![0x5C, u8::try_from(tag.as_bytes().len()).unwrap()];
    list.extend_from_slice(tag.as_bytes());
    let (_, sw) = send(&mut c, &get_data(&list));
    assert_eq!(sw, StatusWord(0x6982));
}

#[test]
fn a_malformed_get_data_has_the_part_1_table_7_words() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    // No tag list, length that disagrees, empty tag, four tag bytes.
    for bad in [
        &[0x5D, 0x03, 0x5F, 0xC1, 0x02][..],
        &[0x5C, 0x04, 0x5F, 0xC1, 0x02],
        &[0x5C, 0x00],
        &[0x5C, 0x04, 0x5F, 0xC1, 0x02, 0x00],
    ] {
        let (_, sw) = send(&mut c, &get_data(bad));
        assert_eq!(sw, StatusWord(0x6A80), "{bad:02X?}");
    }
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0x00)
        .with_data(&CHUID_TAG_LIST)
        .with_le(256);
    assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6A86));
}

#[test]
fn secure_messaging_is_6882_and_an_unknown_instruction_6d00() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    for cla in [0x0C, 0x1C] {
        let cmd = Command::new(cla, 0xCB, 0x3F, 0xFF).with_data(&CHUID_TAG_LIST);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6882), "CLA {cla:02X}");
    }
    // None of these is a PIV instruction, nor GET RESPONSE.
    for ins in [0x00, 0x01, 0xC1, 0xFF] {
        let cmd = Command::new(0x00, ins, 0x00, 0x00);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6D00), "INS {ins:02X}");
    }
}

#[test]
fn chaining_class_on_a_command_that_does_not_chain_is_6e00() {
    let mut c = card(&[]);
    let cmd = Command::new(0x10, 0xCB, 0x3F, 0xFF).with_data(&CHUID_TAG_LIST);
    assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6E00));
}

#[test]
fn a_malformed_apdu_is_6700() {
    let mut c = card(&[]);
    let mut out = [0u8; MAX_RESPONSE_LEN];
    // Lc says 5, three bytes follow; and a header cut short.
    for bad in [
        &[0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F][..],
        &[0x00, 0xA4],
    ] {
        let n = c.applet.process(bad, &mut out).unwrap();
        assert_eq!(&out[..n], [0x67, 0x00], "{bad:02X?}");
    }
}

#[test]
fn a_short_le_gets_6cxx_and_exchange_resends_with_the_exact_length() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&CHUID_TAG_LIST)
        .with_le(5);
    let (data, sw) = send(&mut c, &cmd);
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data.len(), 14);
    // select, the Le 5 command, the same command again with Le 14 (0E).
    assert_eq!(c.sent.len(), 3);
    assert_eq!(c.sent[1].last(), Some(&0x05));
    assert_eq!(c.sent[2].last(), Some(&0x0E));
}

#[test]
fn reset_deselects() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    c.applet.reset();
    assert!(!c.applet.is_selected());
    assert_eq!(
        send(&mut c, &get_data(&CHUID_TAG_LIST)).1,
        StatusWord(0x6A82)
    );
}

#[test]
fn a_buffer_too_small_for_the_response_is_an_error_not_a_panic() {
    let mut a = PivApplet::new();
    let mut out = [0u8; 10];
    let mut select_bytes = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    select_bytes.extend_from_slice(&PIV_AID);
    select_bytes.push(0x00);
    assert_eq!(
        a.process(&select_bytes, &mut out),
        Err(apdu_core::Error::BufferTooSmall {
            needed: 26,
            available: 10
        })
    );
}

#[test]
fn a_value_over_the_limit_is_refused_at_configuration() {
    let big = vec![0u8; MAX_OBJECT_VALUE_LEN + 1];
    let err = PivApplet::new().with_chuid(&big).unwrap_err();
    assert_eq!(err.len, 65_536);
    assert_eq!(err.max, 65_535);
    let objects = [(DataObject::PivAuthCert, big.as_slice())];
    let err = PivApplet::new().with_objects(&objects).unwrap_err();
    assert_eq!((err.len, err.max), (65_536, 65_535));
}

/// The BER length switches form at 128: 127 is one octet, 128 is `81 80`. Constructed.
#[test]
fn the_length_form_changes_between_127_and_128_bytes() {
    for (len, head) in [(127usize, vec![0x53, 0x7F]), (128, vec![0x53, 0x81, 0x80])] {
        let value = vec![0x11; len];
        let mut c = Card {
            applet: PivApplet::new().with_chuid(&value).unwrap(),
            sent: Vec::new(),
        };
        send(&mut c, &select(&PIV_AID));
        let (data, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
        assert_eq!(sw, StatusWord::SUCCESS);
        assert_eq!(&data[..head.len()], &head[..], "value of {len} bytes");
        assert_eq!(data.len(), head.len() + len);
    }
}

/// A SELECT the card did not complete does not select: `6C xx` means "not processed", and a buffer that is
/// too small is an error.
#[test]
fn a_select_that_did_not_complete_does_not_select() {
    let mut a = PivApplet::new();
    let mut cmd = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    cmd.extend_from_slice(&PIV_AID);
    let mut short_le = cmd.clone();
    short_le.push(0x01);
    cmd.push(0x00);
    let mut out = [0u8; MAX_RESPONSE_LEN];
    let n = a.process(&short_le, &mut out).unwrap();
    assert_eq!(&out[..n], [0x6C, 24]);
    assert!(!a.is_selected());
    let mut small = [0u8; 10];
    assert!(a.process(&cmd, &mut small).is_err());
    assert!(!a.is_selected());
    let n = a.process(&cmd, &mut out).unwrap();
    assert_eq!(&out[n - 2..n], [0x90, 0x00]);
    assert!(a.is_selected());
}

#[test]
fn a_select_with_a_wrong_p1_or_p2_selects_nothing() {
    for (p1, p2) in [(0x00, 0x00), (0x08, 0x00), (0x04, 0x04), (0x04, 0x0C)] {
        let mut c = card(&[]);
        let cmd = Command::new(0x00, 0xA4, p1, p2)
            .with_data(&PIV_AID)
            .with_le(256);
        assert_eq!(
            send(&mut c, &cmd).1,
            StatusWord(0x6A82),
            "{p1:02X} {p2:02X}"
        );
        assert!(!c.applet.is_selected(), "{p1:02X} {p2:02X}");
    }
}

#[test]
fn a_get_data_with_only_p2_right_is_6a86() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    let cmd = Command::new(0x00, 0xCB, 0x00, 0xFF)
        .with_data(&CHUID_TAG_LIST)
        .with_le(256);
    assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6A86));
}

/// ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3: every secure messaging indication. Constructed.
#[test]
fn every_secure_messaging_class_is_6882() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    for cla in [0x04, 0x08, 0x0C, 0x14, 0x18, 0x1C, 0x05, 0x60, 0x70] {
        for ins in [0xCB, 0x20, 0xC0] {
            let cmd = Command::new(cla, ins, 0x00, 0x00);
            assert_eq!(
                send(&mut c, &cmd).1,
                StatusWord(0x6882),
                "CLA {cla:02X} INS {ins:02X}"
            );
        }
    }
    // A proprietary class and a logical channel (here not open) say nothing about secure messaging.
    for (cla, want) in [(0x84, 0x6E00), (0x01, 0x6881), (0x40, 0x6881)] {
        let cmd = Command::new(cla, 0xCB, 0x3F, 0xFF).with_data(&CHUID_TAG_LIST);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(want), "CLA {cla:02X}");
    }
}

/// ISO/IEC 7816-4:2005 §5.2.2.2, Table 8: `81 03` to `84 00 00 00 03` state the same length as `03`.
/// Constructed; SP 800-73-5 Part 2 sends the short form.
#[test]
fn a_long_form_length_in_the_tag_list_is_accepted() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    for length in [
        &[0x81, 0x03][..],
        &[0x82, 0x00, 0x03],
        &[0x83, 0x00, 0x00, 0x03],
        &[0x84, 0x00, 0x00, 0x00, 0x03],
    ] {
        let mut list = vec![0x5C];
        list.extend_from_slice(length);
        list.extend_from_slice(&[0x5F, 0xC1, 0x02]);
        let (data, sw) = send(&mut c, &get_data(&list));
        assert_eq!(sw, StatusWord::SUCCESS, "{length:02X?}");
        assert_eq!(data[2..], CHUID_VALUE);
    }
    // `80` and `85` are invalid, a long form cut short, and one that disagrees with what follows.
    for bad in [
        &[0x5C, 0x80, 0x5F, 0xC1, 0x02][..],
        &[0x5C, 0x85, 0x00, 0x00, 0x00, 0x00, 0x03, 0x5F, 0xC1, 0x02],
        &[0x5C, 0x82, 0x00],
        &[0x5C, 0x81, 0x04, 0x5F, 0xC1, 0x02],
        &[0x5C, 0x82, 0x01, 0x03, 0x5F, 0xC1, 0x02],
    ] {
        assert_eq!(
            send(&mut c, &get_data(bad)).1,
            StatusWord(0x6A80),
            "{bad:02X?}"
        );
    }
}

#[test]
fn a_refused_class_or_a_malformed_apdu_leaves_the_selection() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    let mut out = [0u8; MAX_RESPONSE_LEN];
    for (command, want) in [
        (&[0x0C, 0xA4, 0x04, 0x00][..], [0x68, 0x82]),
        (&[0x00, 0xA4], [0x67, 0x00]),
    ] {
        let n = c.applet.process(command, &mut out).unwrap();
        assert_eq!(out[..n], want);
        assert!(c.applet.is_selected(), "{command:02X?}");
    }
}

#[test]
fn a_chuid_declared_empty_and_given_no_value_is_53_00() {
    let mut c = Card {
        applet: PivApplet::new().with_empty_objects(&[DataObject::Chuid]),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    let (data, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data, [0x53, 0x00]);
}

/// ISO/IEC 7816-4:2005 §5.1 and §7.1.1: a command without Le is answered with no data field. The SELECT still
/// takes effect. The commands are CONSTRUCTED: those of the tests above without their Le.
#[test]
fn without_le_select_and_get_data_return_no_data() {
    let long = [0x5A; 300];
    let mut c = Card {
        applet: PivApplet::new()
            .with_chuid(&long)
            .unwrap()
            .with_pin(b"000000", 3)
            .unwrap()
            .with_discovery(),
        sent: Vec::new(),
    };
    let select = Command::new(0x00, 0xA4, 0x04, 0x00).with_data(&PIV_AID);
    assert_eq!(send(&mut c, &select), (vec![], StatusWord::SUCCESS));
    assert!(c.applet.is_selected());
    for tags in [&CHUID_TAG_LIST[..], &[0x5C, 0x01, 0x7E][..]] {
        let get = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_data(tags);
        assert_eq!(send(&mut c, &get), (vec![], StatusWord::SUCCESS));
    }
    // Nothing is left to fetch of the long object.
    let get_response = Command::new(0x00, 0xC0, 0x00, 0x00).with_le(256);
    let _ = send(
        &mut c,
        &Command::new(0x00, 0xCB, 0x3F, 0xFF).with_data(&CHUID_TAG_LIST),
    );
    assert_eq!(send(&mut c, &get_response).1, StatusWord(0x6985));
    // An object the card does not hold is still said not to be found.
    let other = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_data(&PIV_AUTH_CERT_TAG_LIST);
    assert_eq!(send(&mut c, &other).1, StatusWord(0x6A82));
}

/// SP 800-73-5 Part 2 §3.1.2 states no order for the two refusals. The card holds no fingerprints (`5FC103`,
/// read with the PIN) here, and says they are not found, not that the PIN is wanted.
#[test]
fn an_absent_object_that_would_need_the_pin_is_6a82() {
    let mut c = card(&[]);
    send(&mut c, &select(&PIV_AID));
    let (_, sw) = send(&mut c, &get_data(&[0x5C, 0x03, 0x5F, 0xC1, 0x03]));
    assert_eq!(sw, StatusWord(0x6A82));
}
