//! Worked APDUs of SP 800-73-5 Part 2, each labelled with its section, and constructed ones
//! labelled `constructed`. Every length below was recomputed by counting the bytes.

use apdu_core::{
    Command, Error, Form, Fragmenter, Response, StatusClass, StatusWord, get_response,
    get_response_for, is_chaining,
};

fn encode(cmd: &Command<'_>, form: Form) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
    let n = cmd.encode_into(form, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

/// from SP 800-73-5 Part 2 Appendix A.1, Table 22, command 1 (and A.2 Table 23, command 1 with
/// `80` for `81`): case 4, Lc 04, data `7C 02 81 00`, Le `00` = 256.
#[test]
fn table_22_request_challenge_is_case_4_with_le_256() {
    let wire = [0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00];
    let (cmd, form) = Command::parse(&wire).unwrap();
    assert_eq!(form, Form::Short);
    assert_eq!((cmd.cla, cmd.ins, cmd.p1, cmd.p2), (0x00, 0x87, 0x08, 0x9B));
    assert_eq!(cmd.data, &[0x7C, 0x02, 0x81, 0x00]);
    assert_eq!(cmd.le, Some(256));
    assert_eq!(encode(&cmd, Form::Short), wire);

    let wire = [0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00, 0x00];
    assert_eq!(
        Command::parse(&wire).unwrap().0.data,
        &[0x7C, 0x02, 0x80, 0x00]
    );
}

/// from SP 800-73-5 Part 2 Appendix A.1, Table 22, command 2, CORRECTED. The standard prints
/// Lc `0C` (12) but the data field `7C 12 82 10` + 16 bytes is 20 bytes long (the `7C` length
/// `12` = 18 agrees with 20). The command has no Le.
#[test]
fn table_22_second_command_printed_lc_does_not_match_its_data() {
    let tail = [
        0x7C, 0x12, 0x82, 0x10, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66,
        0x55, 0x22, 0x11, 0x33, 0x11,
    ];
    assert_eq!(tail.len(), 20);

    let mut as_printed = vec![0x00, 0x87, 0x08, 0x9B, 0x0C];
    as_printed.extend_from_slice(&tail);
    assert_eq!(Command::parse(&as_printed), Err(Error::BadCommandLength));

    let mut corrected = vec![0x00, 0x87, 0x08, 0x9B, 0x14];
    corrected.extend_from_slice(&tail);
    let (cmd, form) = Command::parse(&corrected).unwrap();
    assert_eq!((form, cmd.data, cmd.le), (Form::Short, &tail[..], None));
    assert_eq!(encode(&cmd, Form::Short), corrected);
}

/// from SP 800-73-5 Part 2 Appendix A.2, Table 23, command 2, CORRECTED. Printed Lc `18` (24),
/// printed `7C` length `24`; the data is `7C 24` + `80 10`+16 + `81 10`+16 + `82 00` = 40 bytes
/// and the `7C` value should be 38 (`26`). Only Lc matters to this crate, so the `7C` byte is
/// left as printed.
#[test]
fn table_23_second_command_printed_lc_does_not_match_its_data() {
    let mut body = vec![0x7C, 0x24, 0x80, 0x10];
    body.extend(1u8..=16);
    body.extend_from_slice(&[0x81, 0x10]);
    body.extend_from_slice(&[
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
        0x02,
    ]);
    body.extend_from_slice(&[0x82, 0x00]);
    assert_eq!(body.len(), 40);

    let mut as_printed = vec![0x00, 0x87, 0x08, 0x9B, 0x18];
    as_printed.extend_from_slice(&body);
    as_printed.push(0x00); // Le
    assert_eq!(Command::parse(&as_printed), Err(Error::BadCommandLength));

    let mut corrected = vec![0x00, 0x87, 0x08, 0x9B, 0x28];
    corrected.extend_from_slice(&body);
    corrected.push(0x00);
    let (cmd, _) = Command::parse(&corrected).unwrap();
    assert_eq!((cmd.data.len(), cmd.le), (40, Some(256)));
    assert_eq!(encode(&cmd, Form::Short), corrected);
}

/// from SP 800-73-5 Part 2 Appendix A.3, Table 24: the second command of the chain, exactly as
/// printed: CLA `00`, Lc `0B`, 11 data bytes, Le `00` ("expected length ... is 256 bytes").
const TABLE_24_LAST: [u8; 17] = [
    0x00, 0x87, 0x07, 0x9A, 0x0B, 0x94, 0x53, 0x76, 0xFE, 0xA7, 0x91, 0x72, 0x14, 0x18, 0xBC, 0xA7,
    0x00,
];

/// Table 24 chain: 266 data bytes. The first 12 and the last 11 are printed; the 243 between are
/// `FF` here (constructed, the standard elides 208 of them).
fn table_24_data() -> Vec<u8> {
    let mut data = vec![
        0x7C, 0x82, 0x01, 0x06, 0x82, 0x00, 0x81, 0x82, 0x01, 0x00, 0x00, 0x01,
    ];
    data.resize(255, 0xFF);
    data.extend_from_slice(&TABLE_24_LAST[5..16]);
    data
}

/// from SP 800-73-5 Part 2 Appendix A.3, Table 24 (and A.4.1): `10 87 07 9A FF ...` carries 255
/// bytes with no Le; `00 87 07 9A 0B ... 00` carries the last 11 with Le `00`. 255 + 11 = 266 =
/// 4 + 262 (the `7C 82 01 06` length).
#[test]
fn table_24_chain_splits_into_ff_and_0b() {
    let data = table_24_data();
    assert_eq!(data.len(), 266);
    let cmd = Command::new(0x00, 0x87, 0x07, 0x9A)
        .with_data(&data)
        .with_le(256);
    let chain: Vec<_> = Fragmenter::new(cmd).collect();
    assert_eq!(chain.len(), 2);

    let first = encode(&chain[0], Form::Short);
    assert_eq!(&first[..5], &[0x10, 0x87, 0x07, 0x9A, 0xFF]);
    assert_eq!(first.len(), 5 + 255); // no Le
    assert_eq!(
        &first[5..17],
        &[
            0x7C, 0x82, 0x01, 0x06, 0x82, 0x00, 0x81, 0x82, 0x01, 0x00, 0x00, 0x01
        ]
    );

    assert_eq!(encode(&chain[1], Form::Short), TABLE_24_LAST);
}

/// from SP 800-73-5 Part 2 Appendix A.3, Table 24: the printed last command parses back to the
/// same chain member.
#[test]
fn table_24_last_command_parses() {
    let (cmd, form) = Command::parse(&TABLE_24_LAST).unwrap();
    assert_eq!(form, Form::Short);
    assert!(!is_chaining(cmd.cla));
    assert_eq!(cmd.data.len(), 11);
    assert_eq!(cmd.le, Some(256));
}

/// from SP 800-73-5 Part 2 Appendix A.3 (`'00 C0 00 00 08'`), Appendix A.6 Table 25
/// (`'00 C0 00 00 00'`, `'00 C0 00 00 A3'`, `'00 C0 00 00 1B'`) and §4.2.6.
#[test]
fn get_response_commands_of_the_standard() {
    for (le, wire) in [
        (8, [0x00, 0xC0, 0x00, 0x00, 0x08]),
        (256, [0x00, 0xC0, 0x00, 0x00, 0x00]),
        (163, [0x00, 0xC0, 0x00, 0x00, 0xA3]),
        (27, [0x00, 0xC0, 0x00, 0x00, 0x1B]),
    ] {
        assert_eq!(encode(&get_response(0x00, le), Form::Short), wire);
    }
}

/// from SP 800-73-5 Part 2 Appendix A.3, Table 24 response tail `... 83 61 08`, followed by the
/// `'00 C0 00 00 08'` of the next row; and the GET RESPONSE answer `30 1B 11 06 AE E2 F1 2E 90 00`.
#[test]
fn table_24_response_61_08_leads_to_get_response_08() {
    let tail = [0xF4, 0x69, 0x14, 0xD9, 0x83, 0x61, 0x08];
    let r = Response::parse(&tail).unwrap();
    assert_eq!(r.data, &[0xF4, 0x69, 0x14, 0xD9, 0x83]);
    assert_eq!(r.status.class(), StatusClass::MoreData { available: 8 });
    let next = get_response_for(0x00, r.status).unwrap();
    assert_eq!(encode(&next, Form::Short), [0x00, 0xC0, 0x00, 0x00, 0x08]);

    let last = [0x30, 0x1B, 0x11, 0x06, 0xAE, 0xE2, 0xF1, 0x2E, 0x90, 0x00];
    let r = Response::parse(&last).unwrap();
    assert_eq!(r.data.len(), 8);
    assert_eq!(r.status, StatusWord::SUCCESS);
}

/// from SP 800-73-5 Part 2 Appendix A.6 Table 25: `61 00` ("at least 256 bytes") is followed by
/// `00 C0 00 00 00`.
#[test]
fn table_25_61_00_requests_256() {
    let cmd = get_response_for(0x00, StatusWord::new(0x61, 0x00)).unwrap();
    assert_eq!(encode(&cmd, Form::Short), [0x00, 0xC0, 0x00, 0x00, 0x00]);
}

/// from SP 800-73-5 Part 2 Appendix A.1, Table 22 response: `7C 12 81 10 <16 bytes> 90 00`.
#[test]
fn table_22_response() {
    let mut wire = vec![0x7C, 0x12, 0x81, 0x10];
    wire.extend(1u8..=16);
    wire.extend_from_slice(&[0x90, 0x00]);
    let r = Response::parse(&wire).unwrap();
    assert_eq!(r.data.len(), 20);
    assert!(r.status.is_success());
}

/// SP 800-73-5 Part 2 Appendix A.6 Table 25 and §4.2.4: secure messaging chain. The first APDU is
/// `1C 87 07 9A FF` with 255 bytes (`87 82 01 11 01` + bytes 1-250 of ENCC5), the second is
/// `0C 87 07 9A 23` with 35 bytes (22 of ENCC5, `97 01 00`, `8E 08` + 8 MAC) and Le `00`. Layout
/// from the standard; the ENCC5 and MAC bytes are constructed. 255 + 35 = 290.
#[test]
fn secure_messaging_chain_1c_then_0c() {
    let mut data = vec![0x87, 0x82, 0x01, 0x11, 0x01];
    data.extend((0u8..250).map(|i| i ^ 0x5A)); // ENCC5 bytes 1..=250
    assert_eq!(data.len(), 255);
    data.extend((0u8..22).map(|i| i ^ 0xA5)); // ENCC5 bytes 251..=272
    data.extend_from_slice(&[0x97, 0x01, 0x00, 0x8E, 0x08]);
    data.extend_from_slice(&[0xC1; 8]); // T8(TC-MAC,5)
    assert_eq!(data.len(), 290);

    let cmd = Command::new(0x0C, 0x87, 0x07, 0x9A)
        .with_data(&data)
        .with_le(256);
    let chain: Vec<_> = Fragmenter::new(cmd).collect();
    assert_eq!(chain.len(), 2);
    let first = encode(&chain[0], Form::Short);
    let last = encode(&chain[1], Form::Short);
    assert_eq!(&first[..5], &[0x1C, 0x87, 0x07, 0x9A, 0xFF]);
    assert_eq!(first.len(), 260);
    assert_eq!(&last[..5], &[0x0C, 0x87, 0x07, 0x9A, 0x23]);
    assert_eq!(last.len(), 5 + 35 + 1);
    assert_eq!(last[last.len() - 1], 0x00);
}

/// SP 800-73-5 Part 2 Appendix A.6 Table 25: `0C CB 3F FF 20 87 11 01 ENCC2 97 01 00 8E 08 T8 00`.
/// Lc `20` = 3 + 16 + 3 + 10 = 32. ENCC2 and T8 are constructed.
#[test]
fn secure_messaging_get_data_lc_is_32() {
    let mut wire = vec![0x0C, 0xCB, 0x3F, 0xFF, 0x20, 0x87, 0x11, 0x01];
    wire.extend_from_slice(&[0xE2; 16]);
    wire.extend_from_slice(&[0x97, 0x01, 0x00, 0x8E, 0x08]);
    wire.extend_from_slice(&[0x77; 8]);
    wire.push(0x00);
    let (cmd, form) = Command::parse(&wire).unwrap();
    assert_eq!((form, cmd.data.len(), cmd.le), (Form::Short, 32, Some(256)));
    assert_eq!(encode(&cmd, Form::Short), wire);
}

/// SP 800-73-5 Part 2 Appendix A.6 Table 25: `0C 20 00 80 0A 8E 08 T8 00`: Lc `0A` = 10, case 4.
/// T8 is constructed.
#[test]
fn secure_messaging_verify_without_data_lc_is_10() {
    let mut wire = vec![0x0C, 0x20, 0x00, 0x80, 0x0A, 0x8E, 0x08];
    wire.extend_from_slice(&[0x33; 8]);
    wire.push(0x00);
    let (cmd, _) = Command::parse(&wire).unwrap();
    assert_eq!((cmd.data.len(), cmd.le), (10, Some(256)));
    assert_eq!(encode(&cmd, Form::Short), wire);
}

/// from SP 800-73-5 Part 2 Appendix A.6.1, Table 26: `00 87 27 04 50 7C 4E 81 4A <74 bytes> 82 00 00`.
/// Lc `50` = 80 = 2 + 2 + 74 + 2 (`7C 4E 81 4A`, 74 bytes, `82 00`); the 74 bytes are constructed.
#[test]
fn table_26_lc_is_80() {
    let mut wire = vec![0x00, 0x87, 0x27, 0x04, 0x50, 0x7C, 0x4E, 0x81, 0x4A];
    wire.extend_from_slice(&[0u8; 74]);
    wire.extend_from_slice(&[0x82, 0x00, 0x00]);
    assert_eq!(wire.len(), 5 + 80 + 1);
    let (cmd, _) = Command::parse(&wire).unwrap();
    assert_eq!((cmd.data.len(), cmd.le), (80, Some(256)));
}

/// constructed from the command syntax of SP 800-73-5 Part 2 §3.1.1: CLA `00`, INS `A4`, P1 `04`,
/// P2 `00`, Lc = AID length, AID, Le `00`. The AID `A0 00 00 03 08 00 00 10 00 01 00` is from
/// SP 800-73-5 Part 1 §2.2 (11 bytes).
#[test]
fn select_piv_aid_is_case_4() {
    let aid = [
        0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
    ];
    let cmd = Command::new(0x00, 0xA4, 0x04, 0x00)
        .with_data(&aid)
        .with_le(256);
    let mut expected = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    expected.extend_from_slice(&aid);
    expected.push(0x00);
    assert_eq!(encode(&cmd, Form::Short), expected);
    assert_eq!(expected.len(), 17);
}

/// constructed from SP 800-73-5 Part 2 §3.1.2: CLA `00`, INS `CB`, P1 `3F`, P2 `FF`, Lc `05`,
/// data `5C 03 5F C1 05` (the tag bytes are those of Appendix A.6, "ENCC2"), Le `00`.
#[test]
fn get_data_is_case_4_with_lc_05() {
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&[0x5C, 0x03, 0x5F, 0xC1, 0x05])
        .with_le(256);
    assert_eq!(
        encode(&cmd, Form::Short),
        [
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x00
        ]
    );
}

/// constructed from SP 800-73-5 Part 2 §3.2.1: VERIFY with Lc and data absent is the 4-byte
/// header only (case 1). P2 `80` is constructed.
#[test]
fn verify_status_check_is_case_1() {
    let cmd = Command::new(0x00, 0x20, 0x00, 0x80);
    assert_eq!(encode(&cmd, Form::Short), [0x00, 0x20, 0x00, 0x80]);
    assert_eq!(Command::parse(&[0x00, 0x20, 0x00, 0x80]).unwrap().0, cmd);
}

/// constructed from SP 800-73-5 Part 2 §3.2.2: CHANGE REFERENCE DATA has Lc `10` and "Le Absent",
/// case 3; the 16 data bytes are constructed.
#[test]
fn change_reference_data_is_case_3() {
    let data = [0x31; 16];
    let cmd = Command::new(0x00, 0x24, 0x00, 0x80).with_data(&data);
    let wire = encode(&cmd, Form::Short);
    assert_eq!(&wire[..5], &[0x00, 0x24, 0x00, 0x80, 0x10]);
    assert_eq!(wire.len(), 21);
}
