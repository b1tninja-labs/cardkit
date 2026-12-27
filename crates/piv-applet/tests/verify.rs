//! VERIFY, the retry counter, the security status and the read rules that follow it.
//!
//! The command bytes are CONSTRUCTED from the syntax of SP 800-73-5 Part 2 §3.2.1; the PINs `000000`,
//! `111111` and `00000000` are constructed test values.

mod common;

use apdu_core::{Command, StatusWord};
use common::{Card, get_data, select, send};
use piv_applet::{MAX_PIN_RETRIES, MAX_RESPONSE_LEN, PinConfigError, PivApplet};
use piv_model::{Access, DataObject, PIV_AID, PinError};

const PIN: &[u8] = b"000000";
const RIGHT: [u8; 8] = *b"000000\xFF\xFF";
const WRONG: [u8; 8] = *b"111111\xFF\xFF";

const OK: StatusWord = StatusWord(0x9000);

/// The tag list of an object with a three-byte tag.
fn tag_list(object: DataObject) -> Vec<u8> {
    let tag = object.tag();
    let mut list = vec![0x5C, u8::try_from(tag.as_bytes().len()).unwrap()];
    list.extend_from_slice(tag.as_bytes());
    list
}

/// A selected card holding empty Fingerprints ("PIN") and Printed Information ("PIN or OCC").
fn card() -> Card<'static> {
    let applet = PivApplet::new()
        .with_pin(PIN, 3)
        .unwrap()
        .with_empty_objects(&[DataObject::Fingerprints, DataObject::PrintedInfo]);
    let mut c = Card {
        applet,
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, OK);
    c
}

fn verify(c: &mut Card<'_>, p1: u8, p2: u8, data: &[u8]) -> StatusWord {
    let cmd = Command::new(0x00, 0x20, p1, p2).with_data(data);
    let (out, sw) = send(c, &cmd);
    assert!(out.is_empty(), "VERIFY returns no data");
    sw
}

fn present(c: &mut Card<'_>, data: &[u8]) -> StatusWord {
    verify(c, 0x00, 0x80, data)
}

fn query(c: &mut Card<'_>) -> StatusWord {
    verify(c, 0x00, 0x80, &[])
}

fn read(c: &mut Card<'_>, object: DataObject) -> StatusWord {
    send(c, &get_data(&tag_list(object))).1
}

#[test]
fn the_right_pin_sets_the_security_status() {
    let mut c = card();
    assert!(!c.applet.is_pin_verified());
    assert_eq!(present(&mut c, &RIGHT), OK);
    assert!(c.applet.is_pin_verified());
    // 00 20 00 80 08 <padded PIN>
    let mut want = vec![0x00, 0x20, 0x00, 0x80, 0x08];
    want.extend_from_slice(&RIGHT);
    assert_eq!(c.sent[1], want);
}

#[test]
fn an_eight_digit_pin_has_no_padding() {
    let mut c = card();
    c.applet = PivApplet::new().with_pin(b"00000000", 3).unwrap();
    send(&mut c, &select(&PIV_AID));
    assert_eq!(present(&mut c, b"00000000"), OK);
}

#[test]
fn a_wrong_pin_spends_a_retry_and_clears_the_status() {
    let mut c = card();
    assert_eq!(present(&mut c, &RIGHT), OK);
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C2));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_retries_left(), Some(2));
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C1));
}

#[test]
fn one_differing_byte_is_a_wrong_pin_wherever_it_is() {
    for at in 0..6 {
        let mut c = card();
        let mut data = RIGHT;
        data[at] = b'1';
        assert_eq!(present(&mut c, &data), StatusWord(0x63C2), "byte {at}");
    }
}

#[test]
fn the_right_pin_restores_the_counter() {
    let mut c = card();
    present(&mut c, &WRONG);
    present(&mut c, &WRONG);
    assert_eq!(present(&mut c, &RIGHT), OK);
    assert_eq!(c.applet.pin_retries_left(), Some(3));
}

/// A selected card whose PIN was given back with `left` of 3 retries.
fn restored_card(left: u8) -> Card<'static> {
    let mut c = card();
    c.applet = PivApplet::new()
        .with_pin_retries_left(PIN, 3, left)
        .unwrap();
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, OK);
    c
}

#[test]
fn a_restored_counter_is_where_the_caller_left_it() {
    let mut c = restored_card(2);
    assert_eq!(c.applet.pin_retries_left(), Some(2));
    assert_eq!(query(&mut c), StatusWord(0x63C2));
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C1));
}

#[test]
fn a_right_pin_restores_the_retry_value_not_the_restored_count() {
    let mut c = restored_card(1);
    assert_eq!(present(&mut c, &RIGHT), OK);
    assert_eq!(c.applet.pin_retries_left(), Some(3));
}

#[test]
fn a_pin_restored_as_blocked_stays_blocked() {
    let mut c = restored_card(0);
    assert_eq!(c.applet.pin_retries_left(), Some(0));
    assert_eq!(present(&mut c, &RIGHT), StatusWord(0x6983));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(query(&mut c), StatusWord(0x63C0));
}

#[test]
fn a_restored_count_above_the_retry_value_is_refused() {
    let restore = |pin: &[u8], retries, left| {
        PivApplet::new()
            .with_pin_retries_left(pin, retries, left)
            .map(|a| a.pin_retries_left())
    };
    assert_eq!(restore(PIN, 3, 3), Ok(Some(3)));
    assert_eq!(restore(PIN, 3, 4), Err(PinConfigError::RetriesLeft(4)));
    assert_eq!(restore(PIN, 0, 0), Err(PinConfigError::Retries(0)));
    assert_eq!(restore(PIN, 11, 1), Err(PinConfigError::Retries(11)));
    assert_eq!(
        restore(b"00000", 3, 1),
        Err(PinConfigError::Reference(PinError::Length(5)))
    );
}

#[test]
fn a_blocked_pin_is_6983_even_for_the_right_value() {
    let mut c = card();
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C2));
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C1));
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x63C0));
    assert_eq!(present(&mut c, &RIGHT), StatusWord(0x6983));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_retries_left(), Some(0));
    assert_eq!(query(&mut c), StatusWord(0x63C0));
}

#[test]
fn the_query_reports_the_counter_or_that_no_verification_is_needed() {
    let mut c = card();
    assert_eq!(query(&mut c), StatusWord(0x63C3));
    assert_eq!(query(&mut c), StatusWord(0x63C3), "the query costs nothing");
    present(&mut c, &RIGHT);
    assert_eq!(query(&mut c), OK);
    assert!(c.applet.is_pin_verified(), "the query leaves the status");
}

#[test]
fn p1_ff_resets_the_status_and_leaves_the_counter() {
    let mut c = card();
    present(&mut c, &WRONG);
    assert_eq!(verify(&mut c, 0xFF, 0x80, &[]), OK);
    assert_eq!(c.applet.pin_retries_left(), Some(2));
    present(&mut c, &RIGHT);
    assert_eq!(verify(&mut c, 0xFF, 0x80, &[]), OK);
    assert!(!c.applet.is_pin_verified());
    assert_eq!(read(&mut c, DataObject::Fingerprints), StatusWord(0x6982));
}

#[test]
fn p1_ff_with_data_is_refused_and_changes_nothing() {
    let mut c = card();
    present(&mut c, &RIGHT);
    assert_eq!(verify(&mut c, 0xFF, 0x80, &RIGHT), StatusWord(0x6A80));
    assert!(c.applet.is_pin_verified());
}

#[test]
fn a_badly_formed_pin_is_6a80_and_costs_nothing() {
    let mut c = card();
    present(&mut c, &RIGHT);
    for bad in [
        &b"000000"[..],        // not padded to 8
        b"000000\xFF\xFF\xFF", // 9 bytes
        b"00000\xFF\xFF\xFF",  // 5 digits
        b"000000\xFF0",        // a digit after the padding
        b"000000\x00\x00",     // padded with 00
        b"abcdef\xFF\xFF",     // not digits
    ] {
        assert_eq!(present(&mut c, bad), StatusWord(0x6A80), "{bad:02X?}");
    }
    assert_eq!(c.applet.pin_retries_left(), Some(3));
    assert!(c.applet.is_pin_verified(), "Part 2 §3.2.1.1: unchanged");
}

#[test]
fn a_p1_other_than_00_and_ff_is_6a86() {
    let mut c = card();
    for p1 in [0x01, 0x80, 0xFE] {
        assert_eq!(verify(&mut c, p1, 0x80, &RIGHT), StatusWord(0x6A86));
    }
    assert!(!c.applet.is_pin_verified());
}

#[test]
fn every_other_key_reference_is_6a88() {
    let mut c = card();
    for p2 in [0x00, 0x81, 0x96, 0x97, 0x98, 0x9B, 0x01] {
        assert_eq!(
            verify(&mut c, 0x00, p2, &WRONG),
            StatusWord(0x6A88),
            "{p2:02X}"
        );
        assert_eq!(
            verify(&mut c, 0xFF, p2, &[]),
            StatusWord(0x6A88),
            "{p2:02X}"
        );
    }
    assert_eq!(c.applet.pin_retries_left(), Some(3));
}

#[test]
fn an_applet_without_a_pin_has_no_reference_80() {
    let mut c = Card {
        applet: PivApplet::new(),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    assert_eq!(query(&mut c), StatusWord(0x6A88));
    assert_eq!(present(&mut c, &RIGHT), StatusWord(0x6A88));
    assert_eq!(c.applet.pin_retries_left(), None);
}

#[test]
fn verify_before_select_is_6a81_and_compares_nothing() {
    let mut c = card();
    c.applet.reset();
    assert_eq!(present(&mut c, &RIGHT), StatusWord(0x6A81));
    assert_eq!(present(&mut c, &WRONG), StatusWord(0x6A81));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_retries_left(), Some(3));
}

#[test]
fn a_chained_verify_is_6884_and_secure_messaging_6882() {
    let mut c = card();
    for (cla, want) in [(0x10, 0x6884), (0x0C, 0x6882), (0x1C, 0x6882)] {
        let cmd = Command::new(cla, 0x20, 0x00, 0x80).with_data(&RIGHT);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(want), "CLA {cla:02X}");
    }
    assert!(!c.applet.is_pin_verified());
}

#[test]
fn get_data_follows_the_security_status() {
    let mut c = card();
    for object in [DataObject::Fingerprints, DataObject::PrintedInfo] {
        assert_eq!(read(&mut c, object), StatusWord(0x6982), "{object:?}");
    }
    assert_eq!(
        DataObject::Fingerprints.read_access().contact,
        Access::Pin,
        "the two rules the applet satisfies with the PIN"
    );
    assert_eq!(
        DataObject::PrintedInfo.read_access().contact,
        Access::PinOrOcc
    );
    present(&mut c, &RIGHT);
    for object in [DataObject::Fingerprints, DataObject::PrintedInfo] {
        assert_eq!(read(&mut c, object), OK, "{object:?}");
    }
    present(&mut c, &WRONG);
    assert_eq!(read(&mut c, DataObject::Fingerprints), StatusWord(0x6982));
}

#[test]
fn selecting_piv_again_or_an_unknown_aid_keeps_the_status() {
    let mut c = card();
    present(&mut c, &RIGHT);
    send(&mut c, &select(&PIV_AID));
    assert!(c.applet.is_pin_verified());
    send(&mut c, &select(&[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]));
    assert!(c.applet.is_pin_verified());
}

#[test]
fn a_card_reset_clears_the_status_and_keeps_the_counter() {
    let mut c = card();
    present(&mut c, &WRONG);
    present(&mut c, &RIGHT);
    c.applet.reset();
    assert!(!c.applet.is_pin_verified());
    send(&mut c, &select(&PIV_AID));
    assert_eq!(read(&mut c, DataObject::Fingerprints), StatusWord(0x6982));
    present(&mut c, &WRONG);
    c.applet.reset();
    assert_eq!(c.applet.pin_retries_left(), Some(2));
}

#[test]
fn a_buffer_too_small_leaves_the_counter_and_the_status() {
    let mut c = card();
    let mut cmd = vec![0x00, 0x20, 0x00, 0x80, 0x08];
    cmd.extend_from_slice(&WRONG);
    let mut small = [0u8; 1];
    assert!(c.applet.process(&cmd, &mut small).is_err());
    assert_eq!(c.applet.pin_retries_left(), Some(3));
    let mut out = [0u8; MAX_RESPONSE_LEN];
    let n = c.applet.process(&cmd, &mut out).unwrap();
    assert_eq!(&out[..n], [0x63, 0xC2]);
}

#[test]
fn a_pin_outside_the_limits_is_refused_at_configuration() {
    let make = |pin: &[u8], retries| PivApplet::new().with_pin(pin, retries).map(|_| ());
    assert_eq!(
        make(b"00000", 3),
        Err(PinConfigError::Reference(PinError::Length(5)))
    );
    assert_eq!(
        make(b"00000a", 3),
        Err(PinConfigError::Reference(PinError::NotDigit))
    );
    assert_eq!(make(PIN, 0), Err(PinConfigError::Retries(0)));
    assert_eq!(make(PIN, 11), Err(PinConfigError::Retries(11)));
    assert_eq!(make(PIN, 1), Ok(()));
    assert_eq!(make(PIN, MAX_PIN_RETRIES), Ok(()));
}

#[test]
fn debug_output_does_not_depend_on_the_pin() {
    let a = PivApplet::new().with_pin(b"000000", 3).unwrap();
    let b = PivApplet::new().with_pin(b"111111", 3).unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}
