//! Byte-exact encodings and parses of every case and form. Vectors are `constructed` unless a
//! comment names the standard; lengths were counted by hand.

use apdu_core::{
    Command, EXTENDED_MAX_LC, EXTENDED_MAX_LE, Error, Form, HEADER_LEN, SHORT_MAX_LC, SHORT_MAX_LE,
};

const H: [u8; 4] = [0x80, 0xCA, 0x9F, 0x7F];

fn cmd() -> Command<'static> {
    Command::new(H[0], H[1], H[2], H[3])
}

fn enc(c: &Command<'_>, form: Form) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
    let n = c.encode_into(form, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn short_case_1_is_the_header() {
    assert_eq!(enc(&cmd(), Form::Short), H);
}

#[test]
fn short_case_2_le_only() {
    assert_eq!(
        enc(&cmd().with_le(0x20), Form::Short),
        [0x80, 0xCA, 0x9F, 0x7F, 0x20]
    );
}

#[test]
fn short_case_3_data_only() {
    assert_eq!(
        enc(&cmd().with_data(&[1, 2, 3]), Form::Short),
        [0x80, 0xCA, 0x9F, 0x7F, 0x03, 1, 2, 3]
    );
}

#[test]
fn short_case_4_lc_then_data_then_le() {
    // Lc (3) and Le (0x10) differ, so a swap of the two positions shows.
    assert_eq!(
        enc(&cmd().with_data(&[1, 2, 3]).with_le(0x10), Form::Short),
        [0x80, 0xCA, 0x9F, 0x7F, 0x03, 1, 2, 3, 0x10]
    );
}

/// CCID 1.1 §7.3 gives the host-side APDU sizes: case 1 `dwLength` 4, case 2 5, case 3 Lc + 5,
/// case 4 Lc + 6.
#[test]
fn short_lengths_match_ccid_dw_length() {
    let data = [0u8; 17];
    assert_eq!(cmd().encoded_len(Form::Short), Ok(4));
    assert_eq!(cmd().with_le(9).encoded_len(Form::Short), Ok(5));
    assert_eq!(cmd().with_data(&data).encoded_len(Form::Short), Ok(17 + 5));
    assert_eq!(
        cmd().with_data(&data).with_le(9).encoded_len(Form::Short),
        Ok(17 + 6)
    );
}

/// CCID 1.1 §5.1: `dwMaxCCIDMessageLength` for the extended level is "between 261 + 10 (header)
/// and 65544 + 10": the largest short APDU is 261 bytes, the largest extended one 65544.
#[test]
fn largest_apdus_match_ccid_message_length_bounds() {
    let data = vec![0u8; SHORT_MAX_LC];
    let c = cmd().with_data(&data).with_le(SHORT_MAX_LE);
    assert_eq!(c.encoded_len(Form::Short), Ok(261));

    let data = vec![0u8; EXTENDED_MAX_LC];
    let c = cmd().with_data(&data).with_le(EXTENDED_MAX_LE);
    assert_eq!(c.encoded_len(Form::Extended), Ok(65_544));
}

#[test]
fn le_256_is_wire_00_in_short_form() {
    assert_eq!(
        enc(&cmd().with_le(256), Form::Short),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00]
    );
    assert_eq!(
        Command::parse(&[0x80, 0xCA, 0x9F, 0x7F, 0x00]).unwrap(),
        (cmd().with_le(256), Form::Short)
    );
    // 255 is FF, not 00.
    assert_eq!(enc(&cmd().with_le(255), Form::Short)[4], 0xFF);
}

#[test]
fn le_65536_is_wire_0000_in_extended_form() {
    // case 2E: 00 + two Le bytes.
    assert_eq!(
        enc(&cmd().with_le(65_536), Form::Extended),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x00, 0x00]
    );
    // case 4E: Le is two bytes after the data.
    assert_eq!(
        enc(&cmd().with_data(&[7]).with_le(65_536), Form::Extended),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x00, 0x01, 7, 0x00, 0x00]
    );
    assert_eq!(
        Command::parse(&[0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x00, 0x00]).unwrap(),
        (cmd().with_le(65_536), Form::Extended)
    );
}

#[test]
fn extended_case_2_le_only() {
    assert_eq!(
        enc(&cmd().with_le(0x0123), Form::Extended),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x01, 0x23]
    );
}

#[test]
fn extended_case_3_data_only() {
    assert_eq!(
        enc(&cmd().with_data(&[9, 8]), Form::Extended),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x00, 0x02, 9, 8]
    );
}

#[test]
fn extended_case_4_lc_then_data_then_le() {
    assert_eq!(
        enc(&cmd().with_data(&[9, 8]).with_le(0x0102), Form::Extended),
        [0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x00, 0x02, 9, 8, 0x01, 0x02]
    );
}

#[test]
fn extended_lc_is_big_endian() {
    let data = vec![0xEE; 0x0102];
    let wire = enc(&cmd().with_data(&data), Form::Extended);
    assert_eq!(&wire[..7], &[0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x01, 0x02]);
    assert_eq!(wire.len(), HEADER_LEN + 3 + 0x0102);
}

#[test]
fn lc_255_fits_short_and_256_does_not() {
    let d255 = [0xAB; 255];
    let d256 = [0xAB; 256];
    let wire = enc(&cmd().with_data(&d255), Form::Short);
    assert_eq!(wire[4], 0xFF);
    assert_eq!(wire.len(), 4 + 1 + 255);
    assert_eq!(cmd().with_data(&d255).natural_form(), Ok(Form::Short));

    let mut buf = [0u8; 1000];
    assert_eq!(
        cmd().with_data(&d256).encode_into(Form::Short, &mut buf),
        Err(Error::DataTooLong { len: 256, max: 255 })
    );
    assert_eq!(cmd().with_data(&d256).natural_form(), Ok(Form::Extended));
}

#[test]
fn a_256_byte_payload_goes_extended_with_lc_0100() {
    let d = [0x5A; 256];
    let c = cmd().with_data(&d);
    let wire = enc(&c, c.natural_form().unwrap());
    assert_eq!(&wire[..7], &[0x80, 0xCA, 0x9F, 0x7F, 0x00, 0x01, 0x00]);
    assert_eq!(wire.len(), 4 + 3 + 256);
    assert_eq!(Command::parse(&wire).unwrap(), (c, Form::Extended));
}

#[test]
fn natural_form_follows_le_too() {
    assert_eq!(cmd().with_le(256).natural_form(), Ok(Form::Short));
    assert_eq!(cmd().with_le(257).natural_form(), Ok(Form::Extended));
    assert_eq!(cmd().with_le(65_536).natural_form(), Ok(Form::Extended));
    assert!(matches!(
        cmd().with_le(65_537).natural_form(),
        Err(Error::LeOutOfRange { .. })
    ));
}

#[test]
fn extended_data_limit() {
    let d = vec![0u8; 65_536];
    let mut buf = vec![0u8; 70_000];
    assert_eq!(
        cmd()
            .with_data(&d[..65_535])
            .encode_into(Form::Extended, &mut buf),
        Ok(4 + 3 + 65_535)
    );
    assert_eq!(
        cmd().with_data(&d).encode_into(Form::Extended, &mut buf),
        Err(Error::DataTooLong {
            len: 65_536,
            max: 65_535
        })
    );
    assert!(cmd().with_data(&d).natural_form().is_err());
}

#[test]
fn le_out_of_range_is_its_own_error() {
    let mut buf = [0u8; 16];
    for (le, form, max) in [
        (0, Form::Short, 256),
        (257, Form::Short, 256),
        (0, Form::Extended, 65_536),
        (65_537, Form::Extended, 65_536),
    ] {
        assert_eq!(
            cmd().with_le(le).encode_into(form, &mut buf),
            Err(Error::LeOutOfRange { le, max })
        );
    }
}

#[test]
fn buffer_too_small_reports_the_need_and_writes_nothing() {
    let c = cmd().with_data(&[1, 2, 3]).with_le(5);
    let mut buf = [0xEE; 8]; // needs 9
    assert_eq!(
        c.encode_into(Form::Short, &mut buf),
        Err(Error::BufferTooSmall {
            needed: 9,
            available: 8
        })
    );
    assert_eq!(buf, [0xEE; 8]);
    let mut exact = [0u8; 9];
    assert_eq!(c.encode_into(Form::Short, &mut exact), Ok(9));
}

#[test]
fn a_longer_buffer_is_left_untouched_past_the_length_returned() {
    let mut buf = [0xEE; 12];
    let n = cmd().with_le(1).encode_into(Form::Short, &mut buf).unwrap();
    assert_eq!(n, 5);
    assert_eq!(&buf[5..], &[0xEE; 7]);
}

// ---- parse side (ISO/IEC 7816-3:2006 §12.1.3 length decoding, Table 13) ----

#[test]
fn parse_every_short_case() {
    assert_eq!(Command::parse(&H).unwrap(), (cmd(), Form::Short));
    assert_eq!(
        Command::parse(&[0x80, 0xCA, 0x9F, 0x7F, 0x20]).unwrap(),
        (cmd().with_le(0x20), Form::Short)
    );
    assert_eq!(
        Command::parse(&[0x80, 0xCA, 0x9F, 0x7F, 0x02, 0xA, 0xB]).unwrap(),
        (cmd().with_data(&[0xA, 0xB]), Form::Short)
    );
    assert_eq!(
        Command::parse(&[0x80, 0xCA, 0x9F, 0x7F, 0x02, 0xA, 0xB, 0x10]).unwrap(),
        (cmd().with_data(&[0xA, 0xB]).with_le(0x10), Form::Short)
    );
}

#[test]
fn parse_every_extended_case() {
    let h = &H[..];
    let mut v = h.to_vec();
    v.extend_from_slice(&[0x00, 0x00, 0x03, 1, 2, 3]);
    assert_eq!(
        Command::parse(&v).unwrap(),
        (cmd().with_data(&[1, 2, 3]), Form::Extended)
    );
    v.extend_from_slice(&[0x01, 0x00]);
    assert_eq!(
        Command::parse(&v).unwrap(),
        (cmd().with_data(&[1, 2, 3]).with_le(256), Form::Extended)
    );
}

/// Short vs extended is decided by `b1` alone: `00 00 01 xx` has b1 = 0 and is extended with
/// Lc 1, never "short Lc 0".
#[test]
fn parse_ambiguity_resolved_by_first_body_byte() {
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x00, 0x01, 0x77]).unwrap(),
        (Command::new(1, 2, 3, 4).with_data(&[0x77]), Form::Extended)
    );
    // Body of 2 bytes whose first is non-zero is a 1-byte payload, not Le + junk.
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x01, 0x77]).unwrap(),
        (Command::new(1, 2, 3, 4).with_data(&[0x77]), Form::Short)
    );
}

#[test]
fn parse_rejects_malformed_input() {
    assert_eq!(Command::parse(&[]), Err(Error::CommandTooShort));
    assert_eq!(Command::parse(&[1, 2, 3]), Err(Error::CommandTooShort));
    // short Lc 0 with a trailing byte
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x05]),
        Err(Error::BadCommandLength)
    );
    // Lc says 3, only 2 data bytes
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x03, 9, 9]),
        Err(Error::BadCommandLength)
    );
    // Lc says 1, two extra bytes
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x01, 9, 9, 9]),
        Err(Error::BadCommandLength)
    );
    // extended Lc 0 with a body
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x00, 0x00, 0x55]),
        Err(Error::BadCommandLength)
    );
    // extended Lc 2 but one data byte
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x00, 0x02, 9]),
        Err(Error::BadCommandLength)
    );
    // extended Lc 1 with 4 trailing bytes (3 would be a valid case 4E: data 9, Le 0909)
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x00, 0x01, 9, 9, 9, 9]),
        Err(Error::BadCommandLength)
    );
    assert_eq!(
        Command::parse(&[1, 2, 3, 4, 0x00, 0x00, 0x01, 9, 9, 9])
            .unwrap()
            .0
            .le,
        Some(0x0909)
    );
}

#[test]
fn encode_then_parse_agrees_on_every_form_and_case() {
    let data = [3u8; 300];
    for (d, le) in [
        (&data[..0], None),
        (&data[..0], Some(1)),
        (&data[..0], Some(256)),
        (&data[..10], None),
        (&data[..10], Some(256)),
        (&data[..255], Some(1)),
    ] {
        let mut c = cmd().with_data(d);
        c.le = le;
        for form in [Form::Short, Form::Extended] {
            let wire = enc(&c, form);
            // A header-only command is the same 4 bytes in both forms and parses as short.
            let seen = if c.data.is_empty() && c.le.is_none() {
                Form::Short
            } else {
                form
            };
            assert_eq!(Command::parse(&wire).unwrap(), (c, seen));
        }
    }
}

#[test]
fn parse_rejects_extended_lc_zero_even_when_the_rest_looks_like_a_case_4e() {
    // constructed. ISO/IEC 7816-3:2006 §12.1.3 (cases 3E, 4E): the extended Lc is `00` followed by
    // two bytes not `0000`. `00 00 00` then two more bytes would read as a case 4E with no data if
    // the zero Lc were let through; the decoding table makes it an invalid command APDU.
    for body in [
        vec![0x00, 0x00, 0x00, 0x01, 0x00],
        vec![0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0x00, 0x00, 0x00, 0xAA],
    ] {
        let mut apdu = vec![0x00, 0xCA, 0x01, 0x02];
        apdu.extend(body);
        assert_eq!(
            Command::parse(&apdu),
            Err(Error::BadCommandLength),
            "{apdu:02X?}"
        );
    }
}
