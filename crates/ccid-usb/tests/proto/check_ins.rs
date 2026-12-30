//! The optional INS check of `abPINApdu`, CCID 1.1 §6.1.11.7. Every message is constructed.

use ccid_usb::proto::{PinApduError, PinOperation, check_pin_apdu_ins};

#[test]
fn only_ins_20h_and_24h_pass() {
    for ins in 0..=255u8 {
        let apdu = [0x00, ins, 0x00, 0x01];
        let want = match ins {
            0x20 | 0x24 => Ok(()),
            other => Err(PinApduError::InsNotAllowed(other)),
        };
        assert_eq!(check_pin_apdu_ins(&apdu), want, "{ins:02X}");
    }
}

#[test]
fn an_apdu_without_an_ins_byte_is_too_short() {
    assert_eq!(
        check_pin_apdu_ins(&[]),
        Err(PinApduError::TooShort { have: 0 })
    );
    assert_eq!(
        check_pin_apdu_ins(&[0x20]),
        Err(PinApduError::TooShort { have: 1 })
    );
    assert_eq!(check_pin_apdu_ins(&[0x00, 0x20]), Ok(()));
}

fn verify(ins: u8) -> [u8; 19] {
    let mut d = [0u8; 19];
    d[15] = 0x00; // CLA
    d[16] = ins;
    d
}

/// bPINOperation 01h, the 13 fixed bytes with `bNumberMessage` = `n`, then `tail`.
fn modify(n: u8, tail: &[u8]) -> Vec<u8> {
    let mut d = vec![0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n, 0, 0];
    d.extend_from_slice(tail);
    d
}

#[test]
fn the_operation_checks_the_apdu_it_carries() {
    let ok = verify(0x20);
    let bad = verify(0xB0);
    let op = |d| PinOperation::parse(d).unwrap().check_ins();
    assert_eq!(op(&ok[..]), Some(Ok(())));
    assert_eq!(op(&bad[..]), Some(Err(PinApduError::InsNotAllowed(0xB0))));
    // two indices, prologue, APDU 00 24
    let m = modify(2, &[1, 2, 0, 0, 0, 0x00, 0x24]);
    assert_eq!(op(&m[..]), Some(Ok(())));
}

#[test]
fn nothing_is_said_where_the_apdu_cannot_be_located() {
    for n in [0x00, 0xFF] {
        let m = modify(n, &[0, 0, 0, 0, 0x00, 0xB0]);
        assert_eq!(PinOperation::parse(&m).unwrap().check_ins(), None);
    }
    for d in [&[0x02u8][..], &[0x04], &[0x06, 0, 0, 0]] {
        assert_eq!(PinOperation::parse(d).unwrap().check_ins(), None);
    }
}
