//! PUT DATA behind the administrator status, SP 800-73-5 Part 2 §3.3.1, and GENERATE ASYMMETRIC KEY PAIR behind
//! it. Every byte is CONSTRUCTED; the backend and the store are those of `common/admin.rs`.

mod common;

use apdu_core::{Command, StatusWord};
use common::admin::*;
use common::{Card, get_data, select, send};
use piv_applet::{PivApplet, StoreError};
use piv_model::PIV_AID;

const OK: StatusWord = StatusWord::SUCCESS;
const NOT_SATISFIED: StatusWord = StatusWord(0x6982);
const BAD_DATA: StatusWord = StatusWord(0x6A80);
const NOT_BUILT: StatusWord = StatusWord(0x6A81);
const NO_MEMORY: StatusWord = StatusWord(0x6A84);

const CHUID: [u8; 3] = [0x5F, 0xC1, 0x02];
/// Cardholder Fingerprints, read only with the PIN.
const FINGERPRINTS: [u8; 3] = [0x5F, 0xC1, 0x03];

fn tag_list(tag: &[u8]) -> Vec<u8> {
    tlv(0x5C, tag)
}

/// `5C L tag 53 L value`, SP 800-73-5 Part 2 §3.3.1, Table 10.
fn data_field(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut data = tag_list(tag);
    data.extend(tlv(0x53, value));
    data
}

/// PUT DATA, chained by the host when long.
fn put(c: &mut AdminCard, data: &[u8]) -> StatusWord {
    let cmd = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(data);
    let (answer, sw) = send(c, &cmd);
    assert_eq!(answer, []);
    sw
}

fn read(c: &mut AdminCard, tag: &[u8]) -> (Vec<u8>, StatusWord) {
    send(c, &get_data(&tag_list(tag)))
}

fn link(cla: u8, piece: &[u8]) -> Vec<u8> {
    let mut a = vec![cla, 0xDB, 0x3F, 0xFF, low(piece.len())];
    a.extend_from_slice(piece);
    a
}

fn raw(c: &mut AdminCard, command: &[u8]) -> Vec<u8> {
    let mut out = [0; 258];
    let n = c.applet.process(command, &mut out).unwrap();
    out[..n].to_vec()
}

fn admin() -> AdminCard {
    let mut c = card();
    authenticate(&mut c);
    c.sent.clear();
    c
}

#[test]
fn without_the_administrator_nothing_is_written() {
    let mut c = card();
    verify(&mut c);
    let data = data_field(&CHUID, b"new");
    assert_eq!(put(&mut c, &data), NOT_SATISFIED);
    // Nor is anything collected, from the first link on.
    assert_eq!(raw(&mut c, &link(0x10, &data)), [0x69, 0x82]);
    assert_eq!(c.applet.store().commits, 0);
    assert!(c.applet.store().is_wiped());
    assert_eq!(read(&mut c, &CHUID).1, StatusWord(0x6A82));
}

#[test]
fn a_put_object_is_read_back() {
    let mut c = admin();
    assert_eq!(put(&mut c, &data_field(&CHUID, b"first")), OK);
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, b"first"), OK));
    // It is replaced completely.
    assert_eq!(put(&mut c, &data_field(&CHUID, b"2")), OK);
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, b"2"), OK));
    assert_eq!(put(&mut c, &data_field(&CHUID, b"")), OK);
    assert_eq!(read(&mut c, &CHUID), (vec![0x53, 0x00], OK));
    assert!(c.applet.store().is_wiped());
}

#[test]
fn a_long_object_goes_in_by_a_chain_and_out_by_get_response() {
    let mut c = admin();
    let value: Vec<u8> = (0..2000usize).map(|i| low(i % 251) + 1).collect();
    assert_eq!(put(&mut c, &data_field(&CHUID, &value)), OK);
    assert!(c.sent.len() > 7, "the host chained it");
    assert_eq!(c.sent[0][0], 0x10);
    assert!(c.applet.store().is_wiped());
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, &value), OK));
    assert_eq!(c.applet.store().commits, 1);
}

#[test]
fn an_extended_command_needs_no_chain() {
    let mut c = admin();
    let data = data_field(&CHUID, &[7; 600]);
    let mut command = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00];
    command.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    command.extend_from_slice(&data);
    assert_eq!(raw(&mut c, &command), [0x90, 0x00]);
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, &[7; 600]), OK));
}

#[test]
fn the_read_rule_still_holds_for_a_put_object() {
    let mut c = admin();
    assert_eq!(put(&mut c, &data_field(&FINGERPRINTS, &[9; 300])), OK);
    assert_eq!(read(&mut c, &FINGERPRINTS).1, NOT_SATISFIED);
    verify(&mut c);
    assert_eq!(read(&mut c, &FINGERPRINTS), (tlv(0x53, &[9; 300]), OK));
}

#[test]
fn a_put_value_comes_before_a_configured_one() {
    let mut c = Card {
        applet: PivApplet::new()
            .with_chuid(b"configured")
            .unwrap()
            .with_backend(Admin::default())
            .with_store(Store::new(64)),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, b"configured"), OK));
    authenticate(&mut c);
    assert_eq!(put(&mut c, &data_field(&CHUID, b"written")), OK);
    assert_eq!(read(&mut c, &CHUID), (tlv(0x53, b"written"), OK));
}

#[test]
fn an_interrupted_chain_writes_nothing_and_leaves_no_bytes() {
    let data = data_field(&CHUID, &[0x5E; 40]);
    let mut c = admin();
    assert_eq!(raw(&mut c, &link(0x10, &data[..20])), [0x90, 0x00]);
    assert!(!c.applet.store().is_wiped());
    read(&mut c, &CHUID);
    assert!(c.applet.store().is_wiped());
    // The rest alone is not a data field.
    assert_eq!(raw(&mut c, &link(0x00, &data[20..])), [0x6A, 0x80]);
    assert_eq!(c.applet.store().commits, 0);

    assert_eq!(raw(&mut c, &link(0x10, &data[..20])), [0x90, 0x00]);
    c.applet.reset();
    assert!(c.applet.store().is_wiped());
    send(&mut c, &select(&PIV_AID));
    assert_eq!(raw(&mut c, &link(0x00, &data[20..])), [0x69, 0x82]);
    assert_eq!(c.applet.store().commits, 0);
}

#[test]
fn the_status_ends_at_a_reset_and_at_a_failed_authentication() {
    let data = data_field(&CHUID, b"x");
    let mut c = admin();
    c.applet.reset();
    send(&mut c, &select(&PIV_AID));
    assert_eq!(put(&mut c, &data), NOT_SATISFIED);

    let mut c = admin();
    assert_eq!(respond(&mut c, AES128, &[0; 16]), NOT_SATISFIED);
    assert_eq!(put(&mut c, &data), NOT_SATISFIED);
    assert_eq!(c.applet.store().commits, 0);
}

#[test]
fn a_bad_data_field_writes_nothing() {
    let cases: [(&[u8], StatusWord); 10] = [
        (&[], BAD_DATA),
        // no tag list, no `53`
        (&[0x53, 0x00], BAD_DATA),
        (&[0x5C, 0x03, 0x5F, 0xC1, 0x02], BAD_DATA),
        (&[0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x54, 0x00], BAD_DATA),
        // a length that disagrees, either way
        (&[0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x53, 0x02, 0xAA], BAD_DATA),
        (&[0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x53, 0x00, 0xAA], BAD_DATA),
        // no PIV object, and objects not wrapped in `53`
        (&[0x5C, 0x03, 0x5F, 0xC1, 0xFF, 0x53, 0x00], BAD_DATA),
        (&[0x5C, 0x01, 0x7E, 0x53, 0x00], BAD_DATA),
        // the forms of Tables 8 and 9
        (&[0x7E, 0x00], NOT_BUILT),
        (&[0x7F, 0x61, 0x00], NOT_BUILT),
    ];
    for (data, sw) in cases {
        let mut c = admin();
        assert_eq!(put(&mut c, data), sw, "{data:02X?}");
        assert_eq!(c.applet.store().commits, 0);
        assert!(c.applet.store().is_wiped());
    }
}

#[test]
fn p1_p2_are_3f_ff() {
    let data = data_field(&CHUID, b"x");
    for (p1, p2) in [(0x00, 0xFF), (0x3F, 0x00)] {
        let mut c = admin();
        let cmd = Command::new(0x00, 0xDB, p1, p2).with_data(&data);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6A86));
        assert_eq!(c.applet.store().commits, 0);
    }
}

#[test]
fn what_does_not_fit_is_6a84() {
    let mut c = admin();
    let room = c.applet.store().staging.len();
    // The data field is nine bytes longer than the value.
    assert_eq!(put(&mut c, &data_field(&CHUID, &vec![1; room - 9])), OK);
    assert_eq!(
        put(&mut c, &data_field(&CHUID, &vec![1; room - 8])),
        NO_MEMORY
    );
    assert_eq!(c.applet.store().commits, 1);
    assert!(c.applet.store().is_wiped());
}

#[test]
fn a_store_error_is_a_status_word() {
    for (error, sw) in [
        (StoreError::Full, 0x6A84),
        (StoreError::Unsupported, 0x6A81),
        (StoreError::Failed, 0x6F00),
    ] {
        let mut store = Store::new(64);
        store.fail = Some(error);
        let mut c = Card {
            applet: PivApplet::new()
                .with_backend(Admin::default())
                .with_store(store),
            sent: Vec::new(),
        };
        send(&mut c, &select(&PIV_AID));
        authenticate(&mut c);
        assert_eq!(put(&mut c, &data_field(&CHUID, b"x")), StatusWord(sw));
    }
}

#[test]
fn without_a_store_put_data_is_6a81() {
    let mut c = Card {
        applet: PivApplet::new()
            .with_backend(Admin::default())
            .with_store(Store::new(0)),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    authenticate(&mut c);
    assert_eq!(put(&mut c, &data_field(&CHUID, b"x")), NOT_BUILT);
    assert_eq!(c.applet.store().commits, 0);
}

#[test]
fn a_buffer_too_small_commits_nothing() {
    let mut c = admin();
    let data = data_field(&CHUID, b"x");
    let command = link(0x00, &data);
    let mut out = [0; 1];
    assert!(c.applet.process(&command, &mut out).is_err());
    assert_eq!(c.applet.store().commits, 0);
    assert_eq!(raw(&mut c, &command), [0x90, 0x00]);
    assert_eq!(c.applet.store().commits, 1);
}

#[test]
fn generate_succeeds_for_an_authenticated_administrator_only() {
    let generate = [
        0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x11, 0x00,
    ];
    let mut c = card();
    assert_eq!(raw(&mut c, &generate), [0x69, 0x82]);
    assert_eq!(c.applet.backend().generated, 0);
    authenticate(&mut c);
    let answer = raw(&mut c, &generate);
    assert_eq!(answer[..5], [0x7F, 0x49, 67, 0x86, 65]);
    assert_eq!(answer[answer.len() - 2..], [0x90, 0x00]);
    assert_eq!(c.applet.backend().generated, 1);
}

#[test]
fn a_put_data_link_ends_an_authentication() {
    let mut c = admin();
    let drawn = challenge(&mut c, AES128);
    assert_eq!(put(&mut c, &data_field(&CHUID, b"x")), NOT_SATISFIED);
    assert_eq!(
        respond(&mut c, AES128, &encrypt(AES128, &drawn)),
        NOT_SATISFIED
    );
}

#[test]
fn a_chain_of_another_channel_leaves_no_put_data_bytes() {
    let data = data_field(&CHUID, &[0x5E; 40]);
    let mut c = admin();
    let mut pick = vec![0x01, 0xA4, 0x04, 0x00, 0x0B];
    pick.extend_from_slice(&PIV_AID);
    pick.push(0x00);
    let answer = raw(&mut c, &pick);
    assert_eq!(answer[answer.len() - 2..], [0x90, 0x00]);
    assert_eq!(raw(&mut c, &link(0x10, &data[..20])), [0x90, 0x00]);
    assert!(!c.applet.store().is_wiped());
    // A link on channel 1 takes the place of the chain.
    assert_eq!(
        raw(&mut c, &[0x11, 0x87, 0x08, 0x9A, 0x01, 0x7C]),
        [0x90, 0x00]
    );
    assert!(c.applet.store().is_wiped());
}

/// `BufferTooSmall` leaves the state unchanged, so the command that got it must not have written over the data
/// of a chain that is then still there.
#[test]
fn a_call_that_fails_leaves_the_data_of_another_channels_chain() {
    let data = data_field(&CHUID, &[0xAA; 4]);
    let mut c = admin();
    assert_eq!(
        raw(&mut c, &[0x00, 0x70, 0x00, 0x00, 0x01]),
        [0x01, 0x90, 0x00]
    );
    let mut pick = vec![0x01, 0xA4, 0x04, 0x00, 0x0B];
    pick.extend_from_slice(&PIV_AID);
    pick.push(0x00);
    let answer = raw(&mut c, &pick);
    assert_eq!(answer[answer.len() - 2..], [0x90, 0x00]);
    let drawn = raw(
        &mut c,
        &[0x01, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00],
    );
    let mut respond = vec![0x01, 0x87, 0x08, 0x9B, 0x14, 0x7C, 0x12, 0x82, 0x10];
    respond.extend(encrypt(AES128, &drawn[4..20]));
    assert_eq!(raw(&mut c, &respond), [0x90, 0x00]);
    assert_eq!(raw(&mut c, &link(0x10, &data[..9])), [0x90, 0x00]);
    let other = data_field(&CHUID, &[0xBB; 4]);
    for cla in [0x01, 0x11] {
        let mut tiny = [0; 1];
        assert!(c.applet.process(&link(cla, &other), &mut tiny).is_err());
    }
    assert_eq!(raw(&mut c, &link(0x00, &data[9..])), [0x90, 0x00]);
    assert_eq!(
        c.applet.store().objects[&piv_model::DataObject::Chuid],
        [0xAA; 4]
    );
}

/// What SP 800-73-5 Part 2 §3.3.1 does not say: an Le is ignored, and no value is checked against what its
/// object holds (three bytes that are no CHUID are taken for one). The command bytes are CONSTRUCTED.
#[test]
fn an_le_is_ignored_and_no_value_is_checked() {
    let mut c = admin();
    let data = data_field(&CHUID, &[0xFF, 0x00, 0xFF]);
    let cmd = Command::new(0x00, 0xDB, 0x3F, 0xFF)
        .with_data(&data)
        .with_le(1);
    assert_eq!(send(&mut c, &cmd), (vec![], OK));
    assert_eq!(read(&mut c, &CHUID).0, [0x53, 0x03, 0xFF, 0x00, 0xFF]);
}

#[test]
fn put_data_before_select_is_6a81() {
    let mut c = admin();
    c.applet.reset();
    assert_eq!(put(&mut c, &data_field(&CHUID, b"x")), NOT_BUILT);
    assert_eq!(c.applet.store().commits, 0);
}

/// As GENERAL AUTHENTICATE, GENERATE without Le is answered with its data (ROADMAP). CONSTRUCTED.
#[test]
fn generate_without_le_still_returns_the_public_key() {
    let mut c = admin();
    let answer = raw(
        &mut c,
        &[0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x11],
    );
    assert!(answer.len() > 2);
    assert_eq!(answer[..2], [0x7F, 0x49]);
}
