//! `61 xx` and GET RESPONSE: a response longer than 256 data bytes.
//!
//! The command bytes are CONSTRUCTED from ISO/IEC 7816-4:2005 §7.6.1 and SP 800-73-5 Part 2 Appendix A.4.1
//! Command 3; the object values are constructed patterns and the PIN `000000` is a constructed test value.

mod common;

use apdu_core::{Command, StatusWord};
use common::{CHUID_TAG_LIST, Card, get_data, select, send};
use piv_applet::{MAX_OBJECT_VALUE_LEN, MAX_RESPONSE_LEN, PivApplet};
use piv_model::{DataObject, PIV_AID};

/// A value whose bytes show their position, so a lost or repeated byte is seen.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// A selected applet whose CHUID is `value`.
fn selected(value: &[u8]) -> PivApplet<'_> {
    let mut a = PivApplet::new().with_chuid(value).unwrap();
    let mut cmd = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    cmd.extend_from_slice(&PIV_AID);
    let sw = raw(&mut a, &cmd).1;
    assert_eq!(sw, 0x9000);
    a
}

/// One command APDU in; the data and the status word out, with no GET RESPONSE of the host's own.
fn raw(a: &mut PivApplet<'_>, cmd: &[u8]) -> (Vec<u8>, u16) {
    let mut out = [0u8; MAX_RESPONSE_LEN];
    let n = a.process(cmd, &mut out).unwrap();
    let sw = u16::from_be_bytes([out[n - 2], out[n - 1]]);
    (out[..n - 2].to_vec(), sw)
}

/// `00 CB 3F FF 05 5C 03 5F C1 02 00`.
const GET_CHUID: [u8; 11] = [
    0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00,
];

fn get_response(le: u8) -> [u8; 5] {
    [0x00, 0xC0, 0x00, 0x00, le]
}

/// Fetches the whole response of GET DATA the way a host does: `61 xx`, then GET RESPONSE with Le `xx`.
fn fetch(a: &mut PivApplet<'_>) -> (Vec<u8>, Vec<u16>) {
    let (mut data, mut sw) = raw(a, &GET_CHUID);
    let mut words = vec![sw];
    while sw >> 8 == 0x61 {
        let (more, next) = raw(a, &get_response(sw.to_be_bytes()[1]));
        data.extend(more);
        sw = next;
        words.push(sw);
    }
    (data, words)
}

#[test]
fn the_host_reassembles_a_long_object() {
    let value = pattern(1000);
    let mut c = Card {
        applet: PivApplet::new().with_chuid(&value).unwrap(),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    let (data, sw) = send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(sw, StatusWord::SUCCESS);
    let mut want = vec![0x53, 0x82, 0x03, 0xE8];
    want.extend(&value);
    assert_eq!(data, want);
    // SELECT, GET DATA, then GET RESPONSE: 1004 bytes are 256 + 256 + 256 + 236.
    assert_eq!(c.sent.len(), 5);
    assert_eq!(c.sent[2], get_response(0x00));
    assert_eq!(c.sent[4], get_response(236));
}

#[test]
fn sw2_is_00_while_256_or_more_remain_and_the_count_below() {
    let value = pattern(1000);
    let (data, words) = fetch(&mut selected(&value));
    // 748, 492, 236 remain.
    assert_eq!(words, [0x6100, 0x6100, 0x61EC, 0x9000]);
    assert_eq!(data.len(), 1004);
    // Exactly 256 remain (`61 00`), then exactly 255 (`61 FF`). The header is 4 bytes.
    assert_eq!(fetch(&mut selected(&pattern(508))).1, [0x6100, 0x9000]);
    assert_eq!(fetch(&mut selected(&pattern(507))).1, [0x61FF, 0x9000]);
}

#[test]
fn a_response_of_256_bytes_is_one_apdu_and_257_two() {
    // `53 81 FD` and 253 bytes are 256; `53 81 FE` and 254 are 257.
    assert_eq!(fetch(&mut selected(&pattern(253))).1, [0x9000]);
    assert_eq!(fetch(&mut selected(&pattern(254))).1, [0x6101, 0x9000]);
}

#[test]
fn the_two_length_octets_start_at_256_bytes() {
    for (len, header) in [
        (255, vec![0x53, 0x81, 0xFF]),
        (256, vec![0x53, 0x82, 0x01, 0x00]),
    ] {
        let value = pattern(len);
        let (data, _) = fetch(&mut selected(&value));
        assert_eq!(data[..header.len()], header[..], "value of {len} bytes");
        assert_eq!(data[header.len()..], value[..]);
    }
}

#[test]
fn the_longest_value_is_delivered_whole() {
    let value = pattern(MAX_OBJECT_VALUE_LEN);
    let (data, words) = fetch(&mut selected(&value));
    assert_eq!(data[..4], [0x53, 0x82, 0xFF, 0xFF]);
    assert_eq!(data[4..], value[..]);
    assert_eq!(words.last(), Some(&0x9000));
}

#[test]
fn a_smaller_le_takes_a_smaller_part() {
    let value = pattern(300);
    let mut a = selected(&value);
    let (first, sw) = raw(&mut a, &GET_CHUID);
    assert_eq!((first.len(), sw), (256, 0x6130));
    let (part, sw) = raw(&mut a, &get_response(0x10));
    assert_eq!((part.len(), sw), (16, 0x6120));
    let (rest, sw) = raw(&mut a, &get_response(0x00));
    assert_eq!((rest.len(), sw), (32, 0x9000));
    let mut all = first;
    all.extend(part);
    all.extend(rest);
    assert_eq!(all[4..], value[..]);
}

#[test]
fn a_short_le_on_a_long_object_gets_that_many_bytes() {
    let value = pattern(300);
    let mut a = selected(&value);
    let mut cmd = GET_CHUID;
    cmd[10] = 0x20;
    let (data, sw) = raw(&mut a, &cmd);
    // 304 - 32 = 272 remain: `61 00`, not `6C xx`, which cannot state 304.
    assert_eq!((data.len(), sw), (32, 0x6100));
}

#[test]
fn a_6cxx_states_256_as_00() {
    // `53 81 FD` and 253 bytes are 256, and the command asks for 1.
    let value = pattern(253);
    let mut cmd = GET_CHUID;
    cmd[10] = 0x01;
    assert_eq!(raw(&mut selected(&value), &cmd), (vec![], 0x6C00));
}

#[test]
fn get_response_with_nothing_pending_is_6985() {
    let value = pattern(12);
    let mut a = selected(&value);
    assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985);
    raw(&mut a, &GET_CHUID);
    assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985);
    // And after the last part of a long one.
    let value = pattern(300);
    let mut a = selected(&value);
    fetch(&mut a);
    assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985);
}

#[test]
fn any_other_command_discards_the_pending_response() {
    let value = pattern(300);
    let others: [&[u8]; 5] = [
        &[0x00, 0x20, 0x00, 0x80], // VERIFY
        &[0x00, 0x87, 0x00, 0x00], // not built
        &[0x00, 0x01, 0x00, 0x00], // unknown
        &[0x00, 0xA4],             // malformed
        &[0x0C, 0xCB, 0x3F, 0xFF], // secure messaging
    ];
    for other in others {
        let mut a = selected(&value);
        assert_eq!(raw(&mut a, &GET_CHUID).1, 0x6130);
        raw(&mut a, other);
        assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985, "{other:02X?}");
    }
}

#[test]
fn a_refused_get_response_keeps_the_pending_response() {
    let value = pattern(300);
    let mut a = selected(&value);
    raw(&mut a, &GET_CHUID);
    for (bad, want) in [
        (&[0x00, 0xC0, 0x01, 0x00, 0x00][..], 0x6A86),
        (&[0x00, 0xC0, 0x00, 0x01, 0x00], 0x6A86),
        (&[0x00, 0xC0, 0x00, 0x00], 0x6700),
        (&[0x00, 0xC0, 0x00, 0x00, 0x01, 0xAA], 0x6700),
        (&[0x10, 0xC0, 0x00, 0x00, 0x00], 0x6E00),
        (&[0x0C, 0xC0, 0x00, 0x00, 0x00], 0x6882),
    ] {
        assert_eq!(raw(&mut a, bad).1, want, "{bad:02X?}");
    }
    let (rest, sw) = raw(&mut a, &get_response(0));
    assert_eq!((rest.len(), sw), (48, 0x9000));
}

#[test]
fn a_reset_discards_the_pending_response() {
    let value = pattern(300);
    let mut a = selected(&value);
    raw(&mut a, &GET_CHUID);
    a.reset();
    assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985);
}

#[test]
fn a_buffer_too_small_keeps_the_pending_response_where_it_was() {
    let value = pattern(300);
    let mut a = selected(&value);
    let mut small = [0u8; 100];
    // A GET DATA that cannot be answered leaves nothing pending.
    assert!(a.process(&GET_CHUID, &mut small).is_err());
    assert_eq!(raw(&mut a, &get_response(0)).1, 0x6985);
    raw(&mut a, &GET_CHUID);
    // Neither a GET RESPONSE nor another command that fails this way loses a byte.
    assert!(a.process(&get_response(0), &mut small[..10]).is_err());
    assert!(a.process(&GET_CHUID, &mut small).is_err());
    let (rest, sw) = raw(&mut a, &get_response(0));
    assert_eq!((rest.len(), sw), (48, 0x9000));
    assert_eq!(rest[..], value[252..]);
}

#[test]
fn a_long_protected_object_needs_the_pin_and_then_chains() {
    let value = pattern(600);
    let objects = [(DataObject::Fingerprints, value.as_slice())];
    let mut c = Card {
        applet: PivApplet::new()
            .with_pin(b"000000", 3)
            .unwrap()
            .with_objects(&objects)
            .unwrap(),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    let tag = DataObject::Fingerprints.tag();
    let mut list = vec![0x5C, 0x03];
    list.extend_from_slice(tag.as_bytes());
    assert_eq!(send(&mut c, &get_data(&list)).1, StatusWord(0x6982));
    let verify = Command::new(0x00, 0x20, 0x00, 0x80).with_data(b"000000\xFF\xFF");
    assert_eq!(send(&mut c, &verify).1, StatusWord::SUCCESS);
    let (data, sw) = send(&mut c, &get_data(&list));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data[4..], value[..]);
}

/// Extended-length responses are not built: a command with an extended Le of 65,536 gets 256 bytes and
/// `61 xx`. CONSTRUCTED: the GET DATA above with the three byte Le of an extended command.
#[test]
fn an_extended_le_still_gets_parts_of_256_bytes() {
    let value = pattern(1000);
    let mut a = selected(&value);
    let cmd = [
        0x00, 0xCB, 0x3F, 0xFF, 0x00, 0x00, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00, 0x00,
    ];
    let (data, sw) = raw(&mut a, &cmd);
    assert_eq!((data.len(), sw), (256, 0x6100));
}
