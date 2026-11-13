//! Vectors from NIST SP 800-73-5 Part 2, labelled `from SP 800-73-5 Part 2 <section>`. Bytes the
//! standard elides with "..." are filled in and the fill is labelled `constructed`.

mod common;

use apdu_core::Command;
use apdu_exchange::{Capabilities, GetResponseCla, Policy};
use common::{Mock, cat, h, ok, run};

/// from SP 800-73-5 Part 2 A.3, Table 24, command 1 and 2 data. The printed text of the two
/// commands gives 47 + 11 visible bytes; the table says `..` stands for 208 bytes of challenge
/// data. The 208 elided bytes are filled with `FF` (constructed: the standard does not print
/// them; the padding of the PKCS #1 v1.5 block is FF). 255 data bytes are in the first command
/// (47 printed + 208 elided) and 11 in the second, 266 in all.
fn table_24_command_data() -> Vec<u8> {
    cat(&[
        // printed, before the elision (row 1 and the start of row 2)
        &h("7C 82 01 06 82 00 81 82 01 00 00 01 FF FF FF FF"),
        // constructed: the 208 elided bytes
        &[0xFF; 208],
        // printed, after the elision (the rest of row 2, rows 3, 4 and 5)
        &h("FF FF FF FF FF 00 9D F4 6E 09 E7 D6 19"),
        &h("18 53 1E 6E 1C 66 87 C4 3E CF FF"),
        &h("7D 53 47 BD 2E 93 19"),
        // from the second command of Table 24
        &h("94 53 76 FE A7 91 72 14 18 BC A7"),
    ])
}

#[test]
fn table_24_data_is_255_plus_11_bytes() {
    // from SP 800-73-5 Part 2 A.3: Lc FF and Lc 0B.
    let data = table_24_command_data();
    assert_eq!(data.len(), 266);
    assert_eq!(&data[..4], &h("7C 82 01 06"));
    // BER length 0x0106 = 262 = the bytes after the 4-byte tag-and-length header.
    assert_eq!(data.len() - 4, 0x0106);
}

#[test]
fn table_24_chain_then_61_08_then_get_response_08() {
    // from SP 800-73-5 Part 2 A.3 Table 24: `10 87 07 9A FF ...` -> `90 00`;
    // `00 87 07 9A 0B ... 00` -> 256 bytes `61 08`; `00 C0 00 00 08` -> 8 bytes `90 00`.
    // The first reply data (256 bytes, `7C 82 01 04 82 82 01 00 29 69 44 3B 49 AC 5B 70 63 51 A1
    // 5B B5 ... AD F7 ... F4 69 14 D9 83`) has 208 elided bytes, filled with 00 (constructed).
    let data = table_24_command_data();
    let first_response = cat(&[
        &h("7C 82 01 04 82 82 01 00 29 69 44 3B 49 AC 5B 70 63 51 A1 5B B5"),
        &[0x00; 208],
        &h("AD F7 0B 7D A6 4C 6C AA 62 40 C5"),
        &h("FA A8 7E A2 2B DC 92 18 56 8B CE"),
        &h("F4 69 14 D9 83"),
    ]);
    assert_eq!(first_response.len(), 256);
    let last_response = h("30 1B 11 06 AE E2 F1 2E");
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 0B"), &data[255..], &h("00")]),
            ok(cat(&[&first_response, &h("61 08")])),
        ),
        (h("00 C0 00 00 08"), ok(cat(&[&last_response, &h("90 00")]))),
    ];
    let mut m = Mock::new(Capabilities::SHORT_APDU, steps);
    let cmd = Command::new(0x00, 0x87, 0x07, 0x9A)
        .with_data(&data)
        .with_le(256);
    let (got, status) = run(&mut m, &cmd, &Policy::DEFAULT, 300).unwrap();
    assert_eq!(status, 0x9000);
    assert_eq!(got.len(), 264);
    assert_eq!(got, cat(&[&first_response, &last_response]));
}

#[test]
fn table_25_shape_61_00_then_00_c0_00_00_00_then_00_c0_00_00_a3_after_a_0c_command() {
    // Shape from SP 800-73-5 Part 2 A.6 Table 25 and §4.2.6: after a secure-messaging command
    // (CLA 0C) the card answers `... 61 00`, the next piece is requested with `00 C0 00 00 00` and
    // the last with `00 C0 00 00 A3`. The command body and the data are constructed (the printed
    // ones are encrypted and elided), so the label is `constructed` except for the GET RESPONSE
    // bytes and the CLA: they need `GetResponseCla::Fixed(0x00)` because the standard shows `00`
    // after a `0C` command, where FollowCommand would send `0C C0`.
    let piece = [0x11u8; 251];
    let second = [0x22u8; 256];
    let last = [0x33u8; 163];
    let steps = vec![
        (
            h("0C CB 3F FF 02 5C 00 00"),
            ok(cat(&[&piece, &h("61 00")])),
        ),
        (h("00 C0 00 00 00"), ok(cat(&[&second, &h("61 A3")]))),
        (h("00 C0 00 00 A3"), ok(cat(&[&last, &h("90 00")]))),
    ];
    let mut m = Mock::new(Capabilities::SHORT_APDU, steps);
    let cmd = Command::new(0x0C, 0xCB, 0x3F, 0xFF)
        .with_data(&[0x5C, 0x00])
        .with_le(256);
    let policy = Policy::DEFAULT.with_get_response_cla(GetResponseCla::Fixed(0x00));
    let (got, status) = run(&mut m, &cmd, &policy, 1000).unwrap();
    assert_eq!(status, 0x9000);
    assert_eq!(got.len(), 251 + 256 + 163);
}

#[test]
fn following_the_command_cla_would_send_0c_c0_where_the_standard_shows_00_c0() {
    // constructed: the default policy on the same card must NOT match the standard's bytes;
    // this pins the documented deviation (README).
    let steps = vec![
        (h("0C CB 3F FF 02 5C 00 00"), ok(h("AA 61 00"))),
        (h("0C C0 00 00 00"), ok(h("BB 90 00"))),
    ];
    let mut m = Mock::new(Capabilities::SHORT_APDU, steps);
    let cmd = Command::new(0x0C, 0xCB, 0x3F, 0xFF)
        .with_data(&[0x5C, 0x00])
        .with_le(256);
    let (got, status) = run(&mut m, &cmd, &Policy::DEFAULT, 16).unwrap();
    assert_eq!((got, status), (h("AA BB"), 0x9000));
}
