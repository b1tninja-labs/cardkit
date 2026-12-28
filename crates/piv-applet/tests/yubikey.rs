//! What `with_yubikey_compatibility` adds: the 5-byte AID, GET VERSION and the policies of GENERATE.
//!
//! The command bytes are CONSTRUCTED from Yubico's APDU pages for the version and for generating a key pair;
//! none is a recording of a client. `ROADMAP.md` says which clients were run by hand.

mod common;

use apdu_core::{Command, StatusWord};
use common::admin::{Admin, Store, authenticate};
use common::{Card, send};
use piv_applet::{MAX_RESPONSE_LEN, PivApplet};

const OK: StatusWord = StatusWord(0x9000);
const BAD_DATA: StatusWord = StatusWord(0x6A80);

/// `00 A4 04 00 05 A0 00 00 03 08`.
const SHORT_SELECT: [u8; 10] = [0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08];
const GET_VERSION: [u8; 4] = [0x00, 0xFD, 0x00, 0x00];

/// One APDU straight into the applet: the data and the status word.
fn process(applet: &mut PivApplet<'_>, command: &[u8]) -> (Vec<u8>, u16) {
    let mut out = [0; MAX_RESPONSE_LEN];
    let n = applet.process(command, &mut out).unwrap();
    let sw = u16::from_be_bytes([out[n - 2], out[n - 1]]);
    (out[..n - 2].to_vec(), sw)
}

#[test]
fn without_the_setting_the_short_aid_and_get_version_are_unknown() {
    let mut a = PivApplet::new();
    assert_eq!(process(&mut a, &SHORT_SELECT).1, 0x6A82);
    let select = [
        0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
    ];
    assert_eq!(process(&mut a, &select).1, 0x9000);
    assert_eq!(process(&mut a, &GET_VERSION).1, 0x6D00);
}

#[test]
fn the_short_aid_selects_and_the_version_is_answered() {
    let mut a = PivApplet::new().with_yubikey_compatibility([5, 2, 4]);
    assert_eq!(process(&mut a, &GET_VERSION).1, 0x6D00, "not selected");
    assert_eq!(process(&mut a, &SHORT_SELECT).1, 0x9000);
    assert_eq!(process(&mut a, &GET_VERSION), (vec![5, 2, 4], 0x9000));
    // libykpiv and piv-go send a fifth byte, an Le of `00`.
    assert_eq!(
        process(&mut a, &[0x00, 0xFD, 0x00, 0x00, 0x00]),
        (vec![5, 2, 4], 0x9000)
    );
    assert_eq!(process(&mut a, &[0x00, 0xFD, 0x00, 0x00, 0x01]).1, 0x6C03);
    assert_eq!(process(&mut a, &[0x00, 0xFD, 0x01, 0x00]).1, 0x6A86);
    assert_eq!(process(&mut a, &[0x10, 0xFD, 0x00, 0x00]).1, 0x6E00);
    assert_eq!(process(&mut a, &[0x0C, 0xFD, 0x00, 0x00]).1, 0x6882);
    assert_eq!(process(&mut a, &[0x01, 0xFD, 0x00, 0x00]).1, 0x6881);
}

fn generator(compatible: bool) -> Card<'static, Admin, Store> {
    let mut applet = PivApplet::new();
    if compatible {
        applet = applet.with_yubikey_compatibility([5, 2, 4]);
    }
    let mut c = Card {
        applet: applet
            .with_pin(b"000000", 3)
            .unwrap()
            .with_backend(Admin::default())
            .with_store(Store::new(64)),
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &common::select(&piv_model::PIV_AID)).1, OK);
    c
}

/// GENERATE of ECC P-256 in `slot` with `policies` after the mechanism, as the administrator; the status word.
fn generate(c: &mut Card<'static, Admin, Store>, slot: u8, policies: &[u8]) -> StatusWord {
    authenticate(c);
    let mut data = vec![0xAC, 0x00, 0x80, 0x01, 0x11];
    data.extend_from_slice(policies);
    data[1] = u8::try_from(data.len() - 2).unwrap();
    let command = Command::new(0x00, 0x47, 0x00, slot)
        .with_data(&data)
        .with_le(256);
    send(c, &command).1
}

/// CONSTRUCTED: an extended GET DATA of the CHUID and the GET RESPONSE of four bytes that yubikey-manager
/// sends after it on a card it takes to be on USB.
#[test]
fn get_response_without_le_is_taken_only_with_the_setting() {
    let value = [0x5A; 300];
    let select = [
        0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
    ];
    let get = [
        0x00, 0xCB, 0x3F, 0xFF, 0x00, 0x00, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02,
    ];
    let rest = [0x00, 0xC0, 0x00, 0x00];
    for compatible in [true, false] {
        let mut a = PivApplet::new().with_chuid(&value).unwrap();
        if compatible {
            a = a.with_yubikey_compatibility([5, 2, 4]);
        }
        assert_eq!(process(&mut a, &select).1, 0x9000);
        // Without the setting a GET DATA with no Le gets no data, so that one is asked with an Le.
        let mut command = get.to_vec();
        if !compatible {
            command.extend([0x00, 0x00]);
        }
        let (first, sw) = process(&mut a, &command);
        // `53 82 01 2C` and 300 bytes: 48 are left after the first 256.
        assert_eq!((first.len(), sw), (256, 0x6130));
        let (second, sw) = process(&mut a, &rest);
        if compatible {
            assert_eq!((second.len(), sw), (48, 0x9000));
        } else {
            assert_eq!((second.len(), sw), (0, 0x6700));
        }
    }
}

#[test]
fn a_policy_that_says_what_is_enforced_is_taken() {
    for (slot, pin) in [(0x9A, 2), (0x9C, 3), (0x9D, 2), (0x9E, 1)] {
        let mut c = generator(true);
        // The mock backend may make no key: what counts is that the policies change nothing.
        let plain = generate(&mut c, slot, &[]);
        assert_ne!(plain, BAD_DATA, "{slot:02X}");
        for policies in [
            vec![0xAA, 0x01, pin, 0xAB, 0x01, 0x01],
            vec![0xAB, 0x01, 0x01, 0xAA, 0x01, pin],
            vec![0xAA, 0x01, pin],
            vec![0xAB, 0x01, 0x01],
        ] {
            let got = generate(&mut c, slot, &policies);
            assert_eq!(got, plain, "{slot:02X} {policies:02X?}");
        }
    }
}

#[test]
fn a_policy_the_applet_would_not_keep_is_6a80() {
    let mut c = generator(true);
    for (slot, policies) in [
        (0x9A, vec![0xAA, 0x01, 0x01]),
        (0x9A, vec![0xAA, 0x01, 0x03]),
        (0x9C, vec![0xAA, 0x01, 0x02]),
        (0x9E, vec![0xAA, 0x01, 0x02]),
        (0x9A, vec![0xAA, 0x01, 0x00]),
        (0x9A, vec![0xAB, 0x01, 0x02]),
        (0x9A, vec![0xAB, 0x01, 0x03]),
        (0x9A, vec![0xAA, 0x01, 0x02, 0xAA, 0x01, 0x02]),
        (0x9A, vec![0xAB, 0x01, 0x01, 0xAB, 0x01, 0x01]),
        (0x9A, vec![0xAA, 0x02, 0x02, 0x02]),
        (0x9A, vec![0xAA, 0x01]),
        (0x9A, vec![0xAD, 0x01, 0x01]),
    ] {
        let got = generate(&mut c, slot, &policies);
        assert_eq!(got, BAD_DATA, "{slot:02X} {policies:02X?}");
    }
}

#[test]
fn without_the_setting_a_policy_is_6a80() {
    let mut c = generator(false);
    assert_eq!(generate(&mut c, 0x9A, &[0xAA, 0x01, 0x02]), BAD_DATA);
}

/// The five-byte SELECT above and a GET DATA of the Discovery Object, both without Le: CONSTRUCTED. With the
/// setting they are answered with their data.
#[test]
fn with_the_setting_select_and_get_data_without_le_return_data() {
    let mut a = PivApplet::new()
        .with_pin(b"000000", 3)
        .unwrap()
        .with_discovery()
        .with_yubikey_compatibility([5, 2, 4]);
    let (template, sw) = process(&mut a, &SHORT_SELECT);
    assert_eq!((template.len(), sw), (24, 0x9000));
    let get = [0x00, 0xCB, 0x3F, 0xFF, 0x03, 0x5C, 0x01, 0x7E];
    let (object, sw) = process(&mut a, &get);
    assert_eq!((object.len(), sw), (20, 0x9000));
}
