//! Bulk-OUT vectors, one byte-exact assertion per message type.
//!
//! The specification contains no hex dump of any message. Every vector below is assembled by
//! hand from the layout tables of CCID 1.1 §6.1. "from the spec" means the field values come
//! from the specification (cited); "constructed" means the values are invented. The byte
//! assembly is constructed in both cases, and every `dwLength` was recomputed from the tables.

mod common;

use ccid_proto::{
    ClockCommand, ClockStop, Command, CommandBody, Error, LengthRule, MechanicalFunction,
    PowerSelect, ProtocolParameters, T0ApduChanges, T0Parameters, T1Parameters, message_type,
};
use common::{check_command, lim};

fn cmd(slot: u8, seq: u8, body: CommandBody<'_>) -> Command<'_> {
    Command { slot, seq, body }
}

// V1, constructed: slot 1, seq 5, 3.0 V.
#[test]
fn icc_power_on() {
    let bytes = [0x62, 0, 0, 0, 0, 0x01, 0x05, 0x02, 0, 0];
    check_command(
        &bytes,
        &cmd(
            1,
            5,
            CommandBody::IccPowerOn {
                power_select: PowerSelect::V3_0,
            },
        ),
    );
}

// constructed: the four bPowerSelect values of CCID 1.1 §6.1.1.
#[test]
fn power_select_values() {
    for (b, p) in [
        (0, PowerSelect::Automatic),
        (1, PowerSelect::V5_0),
        (2, PowerSelect::V3_0),
        (3, PowerSelect::V1_8),
    ] {
        let bytes = [0x62, 0, 0, 0, 0, 0, 0, b, 0, 0];
        check_command(
            &bytes,
            &cmd(0, 0, CommandBody::IccPowerOn { power_select: p }),
        );
    }
}

// constructed: bPowerSelect 04h is not specified; the error carries the offset (7).
#[test]
fn power_select_out_of_range() {
    let bytes = [0x62, 0, 0, 0, 0, 0, 0, 0x04, 0, 0];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadFieldValue {
            field: "bPowerSelect",
            offset: 7,
            value: 4
        })
    );
}

// V2, constructed: slot 2 seq 7.
#[test]
fn icc_power_off() {
    let bytes = [0x63, 0, 0, 0, 0, 0x02, 0x07, 0, 0, 0];
    check_command(&bytes, &cmd(2, 7, CommandBody::IccPowerOff));
}

// V3, constructed: slot 3 seq 9.
#[test]
fn get_slot_status() {
    let bytes = [0x65, 0, 0, 0, 0, 0x03, 0x09, 0, 0, 0];
    check_command(&bytes, &cmd(3, 9, CommandBody::GetSlotStatus));
}

// V4a, constructed: TPDU level, slot 0, seq 0x2A, SELECT-like data of 5 bytes.
#[test]
fn xfr_block_tpdu() {
    let data = [0x00, 0xA4, 0x04, 0x00, 0x00];
    let bytes = [
        0x6F, 0x05, 0, 0, 0, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0xA4, 0x04, 0x00, 0x00,
    ];
    check_command(
        &bytes,
        &cmd(
            0,
            0x2A,
            CommandBody::XfrBlock {
                bwi: 0,
                level_parameter: 0,
                data: &data,
            },
        ),
    );
}

// V4b, constructed: character level, bBWI 4, wLevelParameter 0x0102 sent as 02 01.
#[test]
fn xfr_block_level_parameter_little_endian() {
    let bytes = [0x6F, 0, 0, 0, 0, 0x00, 0x01, 0x04, 0x02, 0x01];
    check_command(
        &bytes,
        &cmd(
            0,
            1,
            CommandBody::XfrBlock {
                bwi: 4,
                level_parameter: 0x0102,
                data: &[],
            },
        ),
    );
}

// V4c, constructed: extended APDU, wLevelParameter 0010h.
#[test]
fn xfr_block_extended_level_0010() {
    let bytes = [0x6F, 0, 0, 0, 0, 0x00, 0x02, 0x00, 0x10, 0x00];
    check_command(
        &bytes,
        &cmd(
            0,
            2,
            CommandBody::XfrBlock {
                bwi: 0,
                level_parameter: 0x0010,
                data: &[],
            },
        ),
    );
}

// V4d, from the spec (261 is the maximum short APDU T=1 block, CCID 1.1 §6.1.4); header
// constructed. dwLength 261 = 0x0105 goes out as 05 01 00 00.
#[test]
fn xfr_block_dw_length_little_endian() {
    let data: Vec<u8> = (0..261u32).map(|i| (i % 251) as u8).collect();
    let mut bytes = vec![0x6F, 0x05, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&data);
    check_command(
        &bytes,
        &cmd(
            0,
            3,
            CommandBody::XfrBlock {
                bwi: 0,
                level_parameter: 0,
                data: &data,
            },
        ),
    );
}

// V5 and V6, constructed. 6Ch and 6Dh differ by one bit; both must stay distinct.
#[test]
fn get_and_reset_parameters() {
    check_command(
        &[0x6C, 0, 0, 0, 0, 0x00, 0x11, 0, 0, 0],
        &cmd(0, 0x11, CommandBody::GetParameters),
    );
    check_command(
        &[0x6D, 0, 0, 0, 0, 0x00, 0x12, 0, 0, 0],
        &cmd(0, 0x12, CommandBody::ResetParameters),
    );
}

fn t0_params() -> T0Parameters {
    T0Parameters {
        findex_dindex: 0x11,
        tcck_st0: 0x00,
        guard_time: 0x00,
        waiting_integer: 0x0A,
        clock_stop: ClockStop::NotAllowed,
    }
}

fn t1_params() -> T1Parameters {
    T1Parameters {
        findex_dindex: 0x11,
        tcck_st1: 0x10,
        guard_time: 0x00,
        waiting_integers: 0x45,
        clock_stop: ClockStop::NotAllowed,
        ifsc: 0x20,
        nad: 0x00,
    }
}

// V7a, constructed: T=0, bProtocolNum 00h at offset 7, structure at 10..=14, dwLength 5.
#[test]
fn set_parameters_t0() {
    let bytes = [
        0x61, 0x05, 0, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    check_command(
        &bytes,
        &cmd(
            0,
            3,
            CommandBody::SetParameters(ProtocolParameters::T0(t0_params())),
        ),
    );
}

// V7b, constructed: T=1, bProtocolNum 01h at offset 7, BWI 4 CWI 5, IFSC 20h, NAD 00h.
#[test]
fn set_parameters_t1() {
    let bytes = [
        0x61, 0x07, 0, 0, 0, 0x00, 0x04, 0x01, 0x00, 0x00, 0x11, 0x10, 0x00, 0x45, 0x00, 0x20, 0x00,
    ];
    let p = t1_params();
    assert_eq!((p.bwi(), p.cwi()), (4, 5));
    check_command(
        &bytes,
        &cmd(0, 4, CommandBody::SetParameters(ProtocolParameters::T1(p))),
    );
}

// V7c, from the spec (bit definitions of bmTCCKST1, CCID 1.1 §6.1.7): 10h LRC direct,
// 11h CRC direct, 12h LRC inverse, 13h CRC inverse.
#[test]
fn tcck_st1_bits() {
    for (v, crc, inverse) in [
        (0x10, false, false),
        (0x11, true, false),
        (0x12, false, true),
        (0x13, true, true),
    ] {
        let p = T1Parameters {
            tcck_st1: v,
            ..t1_params()
        };
        assert_eq!(
            (p.uses_crc(), p.inverse_convention()),
            (crc, inverse),
            "{v:#x}"
        );
    }
}

// constructed: bProtocolNum and dwLength must agree.
#[test]
fn set_parameters_protocol_length_mismatch() {
    // T=1 selected but only 5 structure bytes
    let bytes = [
        0x61, 0x05, 0, 0, 0, 0x00, 0x03, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::ProtocolStructureMismatch {
            protocol_num: 1,
            dw_length: 5
        })
    );
    // dwLength 6 is neither 5 nor 7
    let bytes = [
        0x61, 0x06, 0, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6,
    ];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadLength {
            message_type: message_type::PC_TO_RDR_SET_PARAMETERS,
            expected: LengthRule::OneOf(&[5, 7]),
            got: 6
        })
    );
    // 80h (2-wire) is reserved and has no defined structure
    let bytes = [
        0x61, 0x05, 0, 0, 0, 0x00, 0x03, 0x80, 0x00, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadFieldValue {
            field: "bProtocolNum",
            offset: 7,
            value: 0x80
        })
    );
}

// V8, constructed: abData starts at offset 10.
#[test]
fn escape() {
    let bytes = [0x6B, 0x03, 0, 0, 0, 0x00, 0x20, 0, 0, 0, 0xAA, 0xBB, 0xCC];
    check_command(
        &bytes,
        &cmd(
            0,
            0x20,
            CommandBody::Escape {
                data: &[0xAA, 0xBB, 0xCC],
            },
        ),
    );
}

// V9, constructed: bClockCommand 01h (stop) at offset 7.
#[test]
fn icc_clock() {
    let bytes = [0x6E, 0, 0, 0, 0, 0x00, 0x21, 0x01, 0, 0];
    check_command(
        &bytes,
        &cmd(
            0,
            0x21,
            CommandBody::IccClock {
                command: ClockCommand::Stop,
            },
        ),
    );
    let bytes = [0x6E, 0, 0, 0, 0, 0x00, 0x21, 0x00, 0, 0];
    check_command(
        &bytes,
        &cmd(
            0,
            0x21,
            CommandBody::IccClock {
                command: ClockCommand::Restart,
            },
        ),
    );
    let bytes = [0x6E, 0, 0, 0, 0, 0x00, 0x21, 0x02, 0, 0];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadFieldValue {
            field: "bClockCommand",
            offset: 7,
            value: 2
        })
    );
}

// V10, constructed: bmChanges 03h, GetResponse class 80h at offset 8, Envelope class FFh at 9.
#[test]
fn t0_apdu() {
    let bytes = [0x6A, 0, 0, 0, 0, 0x00, 0x22, 0x03, 0x80, 0xFF];
    let c = cmd(
        0,
        0x22,
        CommandBody::T0Apdu {
            changes: T0ApduChanges(3),
            class_get_response: 0x80,
            class_envelope: 0xFF,
        },
    );
    check_command(&bytes, &c);
    assert!(T0ApduChanges(1).get_response() && !T0ApduChanges(1).envelope());
    assert!(!T0ApduChanges(2).get_response() && T0ApduChanges(2).envelope());
}

// A5, constructed: CCID 1.1 §6.1.4 says bBWI is "only used" at character or TPDU level for
// T=1, and §6.1.11 says it is "only used for character level exchanges". The two statements
// disagree, and the codec cannot know the exchange level, so both messages carry the byte
// at offset 7 untouched, whatever its value.
#[test]
fn bwi_is_carried_by_xfr_block_and_secure() {
    for bwi in [0x00u8, 0x01, 0x7F, 0xFF] {
        let bytes = [0x6F, 0, 0, 0, 0, 0x00, 0x01, bwi, 0, 0];
        check_command(
            &bytes,
            &cmd(
                0,
                1,
                CommandBody::XfrBlock {
                    bwi,
                    level_parameter: 0,
                    data: &[],
                },
            ),
        );
        let bytes = [0x69, 0, 0, 0, 0, 0x00, 0x01, bwi, 0, 0];
        check_command(
            &bytes,
            &cmd(
                0,
                1,
                CommandBody::Secure {
                    bwi,
                    level_parameter: 0,
                    data: &[],
                },
            ),
        );
    }
}

// V12, constructed: bFunction 04h (lock) at offset 7; all five values of §6.1.12 (A4).
#[test]
fn mechanical() {
    let bytes = [0x71, 0, 0, 0, 0, 0x00, 0x30, 0x04, 0, 0];
    check_command(
        &bytes,
        &cmd(
            0,
            0x30,
            CommandBody::Mechanical {
                function: MechanicalFunction::LockCard,
            },
        ),
    );
    for v in 1..=5u8 {
        let bytes = [0x71, 0, 0, 0, 0, 0x00, 0x30, v, 0, 0];
        let c = Command::parse(&bytes, &lim()).unwrap();
        let CommandBody::Mechanical { function } = c.body else {
            panic!("not Mechanical")
        };
        assert_eq!(function.to_u8(), v);
    }
    for v in [0u8, 6] {
        let bytes = [0x71, 0, 0, 0, 0, 0x00, 0x30, v, 0, 0];
        assert!(matches!(
            Command::parse(&bytes, &lim()),
            Err(Error::BadFieldValue {
                field: "bFunction",
                offset: 7,
                ..
            })
        ));
    }
}

// V13, constructed: slot 2 seq 0x0A, RFU bytes zero.
#[test]
fn abort() {
    let bytes = [0x72, 0, 0, 0, 0, 0x02, 0x0A, 0, 0, 0];
    check_command(&bytes, &cmd(2, 0x0A, CommandBody::Abort));
}

// V14, from the spec (3580 kHz = 00000DFCh and 9600 bps = 00002580h, the worked values of
// the class descriptor, CCID 1.1 §5.1); assembly constructed. dwLength 8.
#[test]
fn set_data_rate_and_clock_frequency() {
    let bytes = [
        0x73, 0x08, 0, 0, 0, 0x00, 0x31, 0, 0, 0, 0xFC, 0x0D, 0, 0, 0x80, 0x25, 0, 0,
    ];
    check_command(
        &bytes,
        &cmd(
            0,
            0x31,
            CommandBody::SetDataRateAndClockFrequency {
                clock_khz: 3580,
                data_rate_bps: 9600,
            },
        ),
    );
}

// constructed: dwLength other than 8 is a BadLength before anything else is read.
#[test]
fn set_data_rate_wrong_length() {
    let bytes = [0x73, 0x04, 0, 0, 0, 0x00, 0x31, 0, 0, 0, 1, 2, 3, 4];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadLength {
            message_type: 0x73,
            expected: LengthRule::Exactly(8),
            got: 4
        })
    );
}

// constructed: a fixed length message with a non-zero dwLength.
#[test]
fn icc_power_on_nonzero_length() {
    let bytes = [0x62, 0x01, 0, 0, 0, 0x00, 0x00, 0, 0, 0, 0xFF];
    assert_eq!(
        Command::parse(&bytes, &lim()),
        Err(Error::BadLength {
            message_type: 0x62,
            expected: LengthRule::Exactly(0),
            got: 1
        })
    );
}
