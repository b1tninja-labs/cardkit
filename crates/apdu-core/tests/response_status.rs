//! Response splitting, status-word classification and GET RESPONSE.

use apdu_core::{
    Command, Error, Form, GET_RESPONSE_INS, Response, StatusClass, StatusWord, get_response,
    get_response_for,
};

#[test]
fn response_of_exactly_two_bytes_has_no_data() {
    let r = Response::parse(&[0x6A, 0x82]).unwrap();
    assert_eq!(r.data, &[] as &[u8]);
    assert_eq!(r.status, StatusWord(0x6A82));
}

#[test]
fn response_of_one_byte_or_none_is_too_short() {
    assert_eq!(Response::parse(&[0x90]), Err(Error::ResponseTooShort));
    assert_eq!(Response::parse(&[]), Err(Error::ResponseTooShort));
}

/// The status is the LAST two bytes; the bytes before it are data even when they look like one.
#[test]
fn status_is_the_trailing_two_bytes() {
    let r = Response::parse(&[0x90, 0x00, 0x61, 0x05]).unwrap();
    assert_eq!(r.data, &[0x90, 0x00]);
    assert_eq!(r.status, StatusWord::new(0x61, 0x05));
}

#[test]
fn response_with_data() {
    let r = Response::parse(&[1, 2, 3, 0x90, 0x00]).unwrap();
    assert_eq!(r.data, &[1, 2, 3]);
    assert!(r.status.is_success());
}

#[test]
fn status_word_bytes() {
    let sw = StatusWord(0x6A82);
    assert_eq!((sw.sw1(), sw.sw2()), (0x6A, 0x82));
    assert_eq!(sw.to_bytes(), [0x6A, 0x82]);
    assert_eq!(StatusWord::new(0x6A, 0x82), sw);
    assert_eq!(u16::from(sw), 0x6A82);
    assert_eq!(StatusWord::from(0x9000u16), StatusWord::SUCCESS);
}

// One table, one loop: splitting it would only hide rows.
#[allow(clippy::too_many_lines)]
#[test]
fn classification_table() {
    use StatusClass as C;
    let cases: &[(u16, StatusClass)] = &[
        (0x9000, C::Success),
        (0x6100, C::MoreData { available: 0 }),
        (0x6108, C::MoreData { available: 8 }),
        (0x61FF, C::MoreData { available: 255 }),
        (
            0x6200,
            C::Warning {
                sw1: 0x62,
                sw2: 0x00,
            },
        ),
        (
            0x6283,
            C::Warning {
                sw1: 0x62,
                sw2: 0x83,
            },
        ),
        (
            0x6300,
            C::Warning {
                sw1: 0x63,
                sw2: 0x00,
            },
        ),
        (
            0x63BF,
            C::Warning {
                sw1: 0x63,
                sw2: 0xBF,
            },
        ),
        (0x63C0, C::Counter { remaining: 0 }),
        (0x63C3, C::Counter { remaining: 3 }),
        (0x63CF, C::Counter { remaining: 15 }),
        (
            0x63D0,
            C::Warning {
                sw1: 0x63,
                sw2: 0xD0,
            },
        ),
        (
            0x6400,
            C::ExecutionError {
                sw1: 0x64,
                sw2: 0x00,
            },
        ),
        (
            0x6581,
            C::ExecutionError {
                sw1: 0x65,
                sw2: 0x81,
            },
        ),
        (
            0x6700,
            C::CheckingError {
                sw1: 0x67,
                sw2: 0x00,
            },
        ),
        (
            0x6882,
            C::CheckingError {
                sw1: 0x68,
                sw2: 0x82,
            },
        ),
        (
            0x6982,
            C::CheckingError {
                sw1: 0x69,
                sw2: 0x82,
            },
        ),
        (
            0x6A82,
            C::CheckingError {
                sw1: 0x6A,
                sw2: 0x82,
            },
        ),
        (
            0x6B00,
            C::CheckingError {
                sw1: 0x6B,
                sw2: 0x00,
            },
        ),
        (0x6C00, C::WrongLength { exact_le: 0 }),
        (0x6C14, C::WrongLength { exact_le: 0x14 }),
        (
            0x6D00,
            C::CheckingError {
                sw1: 0x6D,
                sw2: 0x00,
            },
        ),
        (
            0x6E00,
            C::CheckingError {
                sw1: 0x6E,
                sw2: 0x00,
            },
        ),
        (
            0x6F00,
            C::CheckingError {
                sw1: 0x6F,
                sw2: 0x00,
            },
        ),
        // ISO/IEC 7816-4:2005 §5.1.3 (Figure 1) groups 64XX to 66XX as execution errors.
        (
            0x6600,
            C::ExecutionError {
                sw1: 0x66,
                sw2: 0x00,
            },
        ),
        (
            0x9001,
            C::Unclassified {
                sw1: 0x90,
                sw2: 0x01,
            },
        ),
        (
            0x6000,
            C::Unclassified {
                sw1: 0x60,
                sw2: 0x00,
            },
        ),
        (
            0x7000,
            C::Unclassified {
                sw1: 0x70,
                sw2: 0x00,
            },
        ),
    ];
    for &(raw, expected) in cases {
        assert_eq!(StatusWord(raw).class(), expected, "{raw:04X}");
    }
}

#[test]
fn only_9000_is_success() {
    assert!(StatusWord(0x9000).is_success());
    assert!(!StatusWord(0x6100).is_success());
    assert!(!StatusWord(0x9001).is_success());
}

#[test]
fn display_is_four_hex_digits() {
    assert_eq!(StatusWord(0x0A0B).to_string(), "0A0B");
}

#[test]
fn get_response_builds_00_c0_00_00_le() {
    assert_eq!(GET_RESPONSE_INS, 0xC0);
    let mut buf = [0u8; 8];
    let n = get_response(0x00, 0x1B)
        .encode_into(Form::Short, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x00, 0xC0, 0x00, 0x00, 0x1B]);
}

#[test]
fn get_response_class_is_configurable() {
    let mut buf = [0u8; 8];
    let n = get_response(0x80, 0x10)
        .encode_into(Form::Short, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x80, 0xC0, 0x00, 0x00, 0x10]);
}

#[test]
fn get_response_for_takes_le_from_sw2_and_only_for_61xx() {
    let cmd = get_response_for(0x00, StatusWord(0x6142)).unwrap();
    assert_eq!(cmd.le, Some(0x42));
    assert_eq!(cmd, get_response(0x00, 0x42));
    assert_eq!(
        get_response_for(0x00, StatusWord(0x6100)).unwrap().le,
        Some(256)
    );
    for other in [0x9000, 0x6C10, 0x6A82, 0x6300] {
        assert_eq!(
            get_response_for(0x00, StatusWord(other)),
            None,
            "{other:04X}"
        );
    }
}

#[test]
fn get_response_for_round_trips_through_parse() {
    let cmd = get_response_for(0x00, StatusWord(0x61A3)).unwrap();
    let mut buf = [0u8; 8];
    let n = cmd.encode_into(Form::Short, &mut buf).unwrap();
    assert_eq!(
        Command::parse(&buf[..n]).unwrap(),
        (get_response(0x00, 0xA3), Form::Short)
    );
}

#[test]
fn sw1_66_is_an_execution_error_with_the_rest_of_64_to_66() {
    // ISO/IEC 7816-4:2005 §5.1.3 and Table 5: Figure 1 puts 64XX to 66XX in the execution-error
    // group and Table 5 lists 66XX as "Security-related issues". 67XX is the first checking error.
    for sw2 in [0x00u8, 0x01, 0x80, 0xFF] {
        assert_eq!(
            StatusWord::new(0x66, sw2).class(),
            StatusClass::ExecutionError { sw1: 0x66, sw2 }
        );
    }
    assert_eq!(
        StatusWord(0x6700).class(),
        StatusClass::CheckingError {
            sw1: 0x67,
            sw2: 0x00
        }
    );
}

/// Card-direction encoding: data then SW1 SW2, and `parse` reads back what `encode_into` wrote.
/// Constructed: the vector is `01 02 03` with `90 00`, not taken from the standard.
#[test]
fn response_encodes_data_then_status_and_parses_back() {
    let mut out = [0xEE; 8];
    let n = Response::encode_into(&[1, 2, 3], StatusWord::SUCCESS, &mut out).unwrap();
    assert_eq!(&out[..n], &[1, 2, 3, 0x90, 0x00]);
    assert_eq!(out[5], 0xEE, "bytes past the response are untouched");
    let r = Response::parse(&out[..n]).unwrap();
    assert_eq!((r.data, r.status), (&[1u8, 2, 3][..], StatusWord::SUCCESS));
    let n = Response::encode_into(&[], StatusWord::new(0x6A, 0x82), &mut out).unwrap();
    assert_eq!(&out[..n], &[0x6A, 0x82]);
}

#[test]
fn response_encode_into_a_small_buffer_writes_nothing() {
    let mut out = [0xEE; 4];
    assert_eq!(
        Response::encode_into(&[1, 2, 3], StatusWord::SUCCESS, &mut out),
        Err(Error::BufferTooSmall {
            needed: 5,
            available: 4
        })
    );
    assert_eq!(out, [0xEE; 4]);
}
