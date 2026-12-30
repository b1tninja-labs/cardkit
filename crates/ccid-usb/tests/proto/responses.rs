//! Bulk-IN vectors, CCID 1.1 §6.2. As in `commands.rs`, every message is assembled by hand
//! (the specification has no hex dump); each vector says whether its values come from the
//! specification or are constructed.

use crate::common::{check_response, lim};
use ccid_usb::proto::{
    ClockStatus, ClockStop, Command, CommandBody, CommandStatus, Error, ErrorKind, IccStatus,
    LengthRule, Outcome, PowerSelect, ProtocolParameters, Response, ResponseBody, SlotError,
    SlotStatus, T0Parameters, T1Parameters, outcome,
};

fn rsp(slot: u8, seq: u8, status: u8, error: u8, body: ResponseBody<'_>) -> Response<'_> {
    Response {
        slot,
        seq,
        status: SlotStatus(status),
        error: SlotError(error),
        body,
    }
}

// V15a, constructed: an ATR-less data block carrying SW 90 00.
#[test]
fn data_block_ok() {
    let bytes = [
        0x80, 0x02, 0, 0, 0, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x90, 0x00,
    ];
    let r = rsp(
        0,
        0x2A,
        0,
        0,
        ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[0x90, 0x00],
        },
    );
    check_response(&bytes, &r);
    assert_eq!(outcome(r.status, r.error), Outcome::Ok);
}

// V15b, constructed: ICC present but inactive (1), command failed (1) -> bStatus 41h;
// bError ICC_MUTE = FEh (-2, Table 6.2-2).
#[test]
fn data_block_failed_icc_mute() {
    let bytes = [0x80, 0, 0, 0, 0, 0x00, 0x2A, 0x41, 0xFE, 0x00];
    let r = rsp(
        0,
        0x2A,
        0x41,
        0xFE,
        ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[],
        },
    );
    check_response(&bytes, &r);
    assert_eq!(r.status.icc_status(), IccStatus::PresentInactive);
    assert_eq!(r.status.command_status(), CommandStatus::Failed);
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::Failed(ErrorKind::IccMute)
    );
}

// V15c, from the spec (first row of Table 6.1-2: bmICCStatus 2, bmCommandStatus 1, bError 5,
// "bSlot does not exist"); assembly constructed. bStatus = (1 << 6) | 2 = 42h.
#[test]
fn data_block_slot_does_not_exist() {
    let bytes = [0x80, 0, 0, 0, 0, 0x05, 0x2B, 0x42, 0x05, 0x00];
    let r = rsp(
        5,
        0x2B,
        0x42,
        0x05,
        ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[],
        },
    );
    check_response(&bytes, &r);
    assert_eq!(r.status.icc_status(), IccStatus::NoIcc);
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::Failed(ErrorKind::BadParameterIndex(
            ccid_usb::proto::SLOT_DOES_NOT_EXIST_INDEX
        ))
    );
}

// V15d, constructed: bmCommandStatus 2 = bits 7-6 of 10b -> bStatus 80h; bError is the
// multiplier 3, not an error code.
#[test]
fn data_block_time_extension() {
    let bytes = [0x80, 0, 0, 0, 0, 0x00, 0x2A, 0x80, 0x03, 0x00];
    let r = rsp(
        0,
        0x2A,
        0x80,
        0x03,
        ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[],
        },
    );
    check_response(&bytes, &r);
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::TimeExtension { multiplier: 3 }
    );
}

// V15e, constructed: extended APDU, bChainParameter 10h at offset 9.
#[test]
fn data_block_chain_parameter() {
    let bytes = [0x80, 0, 0, 0, 0, 0x00, 0x2C, 0x00, 0x00, 0x10];
    check_response(
        &bytes,
        &rsp(
            0,
            0x2C,
            0,
            0,
            ResponseBody::DataBlock {
                chain_parameter: 0x10,
                data: &[],
            },
        ),
    );
}

// V16a/b, constructed: bClockStatus at offset 9.
#[test]
fn slot_status() {
    check_response(
        &[0x81, 0, 0, 0, 0, 0x00, 0x03, 0x01, 0x00, 0x00],
        &rsp(
            0,
            3,
            0x01,
            0,
            ResponseBody::SlotStatus {
                clock_status: ClockStatus::Running,
            },
        ),
    );
    check_response(
        &[0x81, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x01],
        &rsp(
            0,
            4,
            0,
            0,
            ResponseBody::SlotStatus {
                clock_status: ClockStatus::StoppedLow,
            },
        ),
    );
    for (b, s) in [
        (2, ClockStatus::StoppedHigh),
        (3, ClockStatus::StoppedUnknown),
        (0x7E, ClockStatus::Rfu(0x7E)),
    ] {
        check_response(
            &[0x81, 0, 0, 0, 0, 0x00, 0x05, 0x00, 0x00, b],
            &rsp(0, 5, 0, 0, ResponseBody::SlotStatus { clock_status: s }),
        );
    }
}

fn t0() -> ProtocolParameters {
    ProtocolParameters::T0(T0Parameters {
        findex_dindex: 0x11,
        tcck_st0: 0,
        guard_time: 0,
        waiting_integer: 0x0A,
        clock_stop: ClockStop::NotAllowed,
    })
}

fn t1() -> ProtocolParameters {
    ProtocolParameters::T1(T1Parameters {
        findex_dindex: 0x11,
        tcck_st1: 0x10,
        guard_time: 0,
        waiting_integers: 0x45,
        clock_stop: ClockStop::NotAllowed,
        ifsc: 0x20,
        nad: 0,
    })
}

// V17a, constructed: T=0. bProtocolNum is at offset 9 (in a command it would be at 7). bStatus
// is 01h, not 00h, so that a parser reading offset 7 would see protocol 1 and fail.
#[test]
fn parameters_t0_protocol_num_at_offset_9() {
    let bytes = [
        0x82, 0x05, 0, 0, 0, 0x00, 0x03, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    check_response(
        &bytes,
        &rsp(
            0,
            3,
            0x01,
            0,
            ResponseBody::Parameters {
                protocol: Some(t0()),
            },
        ),
    );
}

// V17b, constructed: T=1, bProtocolNum 01h at offset 9, dwLength 7.
#[test]
fn parameters_t1() {
    let bytes = [
        0x82, 0x07, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x01, 0x11, 0x10, 0x00, 0x45, 0x00, 0x20, 0x00,
    ];
    check_response(
        &bytes,
        &rsp(
            0,
            4,
            0,
            0,
            ResponseBody::Parameters {
                protocol: Some(t1()),
            },
        ),
    );
}

// V17c, constructed (from the text of CCID 1.1 §6.2.3 and the SetParameters error table): a
// failed SetParameters still reports the current structure. bStatus 40h (active, failed),
// bError 0Ah (offset of bmFindexDindex... is 10), dwLength 5.
#[test]
fn parameters_failed_set_parameters_keeps_structure() {
    let bytes = [
        0x82, 0x05, 0, 0, 0, 0x00, 0x03, 0x40, 0x0A, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    let r = rsp(
        0,
        3,
        0x40,
        0x0A,
        ResponseBody::Parameters {
            protocol: Some(t0()),
        },
    );
    check_response(&bytes, &r);
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::Failed(ErrorKind::BadParameterIndex(10))
    );
}

// V17d, from the spec (CCID 1.1 §6.2.3: Command Not Supported, bError 00h, dwLength
// 00000000h); the bStatus 40h is a reading of an inconsistent bit pattern (A3).
#[test]
fn parameters_command_not_supported_has_no_structure() {
    let bytes = [0x82, 0, 0, 0, 0, 0x00, 0x03, 0x40, 0x00, 0x00];
    let r = rsp(
        0,
        3,
        0x40,
        0x00,
        ResponseBody::Parameters { protocol: None },
    );
    check_response(&bytes, &r);
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::Failed(ErrorKind::CommandNotSupported)
    );
}

// A3, constructed from CCID 1.1 §6.2.3 (read with usb_read): the text gives the pattern
// "01xx0000" for bStatus of a "Command Not Supported" answer. bmICCStatus (bits 1-0) is
// reported by the slot and can be 0, 1 or 2 for any command (the per-command tables list
// "0,1,2"), so the codec does not match the pattern: it recognises the answer by bError 00h
// with dwLength 0 and bmCommandStatus 1, whatever the other bits are.
#[test]
fn parameters_command_not_supported_any_icc_status() {
    for status in [0x40u8, 0x41, 0x42, 0x50, 0x70, 0x7C] {
        let bytes = [0x82, 0, 0, 0, 0, 0x00, 0x03, status, 0x00, 0x00];
        let r = rsp(
            0,
            3,
            status,
            0x00,
            ResponseBody::Parameters { protocol: None },
        );
        check_response(&bytes, &r);
        assert_eq!(
            outcome(r.status, r.error),
            Outcome::Failed(ErrorKind::CommandNotSupported),
            "bStatus {status:#04x}"
        );
    }
}

// constructed: bProtocolNum must agree with dwLength; other lengths are rejected.
#[test]
fn parameters_inconsistent() {
    let bytes = [
        0x82, 0x05, 0, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x0A, 0x00,
    ];
    assert_eq!(
        Response::parse(&bytes, &lim()),
        Err(Error::ProtocolStructureMismatch {
            protocol_num: 1,
            dw_length: 5
        })
    );
    let bytes = [
        0x82, 0x06, 0, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6,
    ];
    assert_eq!(
        Response::parse(&bytes, &lim()),
        Err(Error::BadLength {
            message_type: 0x82,
            expected: LengthRule::OneOf(&[0, 5, 7]),
            got: 6
        })
    );
    // bClockStop above 03h
    let bytes = [
        0x82, 0x05, 0, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x0A, 0x04,
    ];
    assert_eq!(
        Response::parse(&bytes, &lim()),
        Err(Error::BadFieldValue {
            field: "bClockStop",
            offset: 14,
            value: 4
        })
    );
}

// V18, constructed: abData at offset 10, bRFU at 9.
#[test]
fn escape() {
    let bytes = [
        0x83, 0x03, 0, 0, 0, 0x00, 0x20, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE,
    ];
    check_response(
        &bytes,
        &rsp(
            0,
            0x20,
            0,
            0,
            ResponseBody::Escape {
                data: &[0xDE, 0xAD, 0xBE],
            },
        ),
    );
}

// V19, from the spec (3580 kHz and 9600 bps, CCID 1.1 §5.1); assembly constructed.
#[test]
fn data_rate_and_clock_frequency() {
    let bytes = [
        0x84, 0x08, 0, 0, 0, 0x00, 0x31, 0x00, 0x00, 0x00, 0xFC, 0x0D, 0, 0, 0x80, 0x25, 0, 0,
    ];
    check_response(
        &bytes,
        &rsp(
            0,
            0x31,
            0,
            0,
            ResponseBody::DataRateAndClockFrequency {
                clock_khz: 3580,
                data_rate_bps: 9600,
            },
        ),
    );
}

// constructed: the failure path of §6.2.7: an aborted command answers with dwLength 0.
#[test]
fn aborted_data_block_has_zero_length() {
    let bytes = [0x80, 0, 0, 0, 0, 0x00, 0x09, 0x40, 0xFF, 0x00];
    let r = Response::parse(&bytes, &lim()).unwrap();
    assert_eq!(
        outcome(r.status, r.error),
        Outcome::Failed(ErrorKind::CmdAborted)
    );
}

// CCID 1.1 §6.2.7: a short message is Truncated, not a different error.
#[test]
fn interrupted_response_is_truncated() {
    // header promises 4 data bytes, only 2 arrive
    let bytes = [
        0x80, 0x04, 0, 0, 0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x90, 0x00,
    ];
    assert_eq!(
        Response::parse(&bytes, &lim()),
        Err(Error::Truncated {
            needed: 14,
            have: 12
        })
    );
}

// Table 6.1-1: which Bulk-IN type answers which command, and the slot/seq match.
#[test]
fn answers_matches_slot_seq_and_type() {
    let c = Command {
        slot: 2,
        seq: 7,
        body: CommandBody::IccPowerOn {
            power_select: PowerSelect::Automatic,
        },
    };
    let good = rsp(
        2,
        7,
        0,
        0,
        ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[],
        },
    );
    assert!(good.answers(&c));
    assert!(
        !rsp(
            3,
            7,
            0,
            0,
            ResponseBody::DataBlock {
                chain_parameter: 0,
                data: &[]
            }
        )
        .answers(&c)
    );
    assert!(
        !rsp(
            2,
            8,
            0,
            0,
            ResponseBody::DataBlock {
                chain_parameter: 0,
                data: &[]
            }
        )
        .answers(&c)
    );
    assert!(
        !rsp(
            2,
            7,
            0,
            0,
            ResponseBody::SlotStatus {
                clock_status: ClockStatus::Running
            }
        )
        .answers(&c)
    );
    let off = Command {
        slot: 2,
        seq: 7,
        body: CommandBody::IccPowerOff,
    };
    assert!(
        rsp(
            2,
            7,
            0,
            0,
            ResponseBody::SlotStatus {
                clock_status: ClockStatus::Running
            }
        )
        .answers(&off)
    );
}

// constructed (ambiguity A19): bNadValue and bIFSC are not range checked, whatever the
// request table says; FFh must survive a parse and a re-encode.
#[test]
fn t1_nad_and_ifsc_are_not_range_checked() {
    let bytes = [
        0x82, 0x07, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x01, 0x11, 0x10, 0x00, 0x45, 0x00, 0xFF, 0xFF,
    ];
    let p = ProtocolParameters::T1(T1Parameters {
        ifsc: 0xFF,
        nad: 0xFF,
        ..match t1() {
            ProtocolParameters::T1(p) => p,
            ProtocolParameters::T0(_) => unreachable!(),
        }
    });
    check_response(
        &bytes,
        &rsp(0, 4, 0, 0, ResponseBody::Parameters { protocol: Some(p) }),
    );
}
