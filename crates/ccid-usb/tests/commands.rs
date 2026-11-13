//! The commands, byte for byte, against a scripted pipe. Every message is `constructed` (CCID 1.1
//! has no hex dumps): the literal strings were assembled from the layout tables of §6.1 and §6.2,
//! the rest is built with the `ccid-proto` encoder so that a wrong offset shared by both sides
//! cannot hide behind the encoder alone.

mod common;

use apdu_core::Command as Apdu;
use apdu_exchange::{Buffers, Policy, Transmit, exchange};
use ccid_proto::{
    ClockStatus, ErrorKind, IccStatus, Interrupt, PowerSelect, SlotError, SlotStatus,
};
use ccid_usb::{Error, Reader};
use common::{
    MockError, Script, Step, blob, blob_features_max, cat, class_with, data_block, h, slot_status,
    xfr,
};

/// constructed: the PIV AID `A0 00 00 03 08 00 00 10 00` (9 bytes).
const AID: [u8; 9] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00];

fn short_reader(steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    Reader::from_configuration(Script::new(steps), &blob(), scratch).unwrap()
}

fn extended_reader(steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    let cfg = blob_features_max(0x0004_00BE, 271);
    Reader::from_configuration(Script::new(steps), &cfg, scratch).unwrap()
}

// ---- IccPowerOn, IccPowerOff, GetSlotStatus -----------------------------------------------

#[test]
fn power_on_returns_the_atr_bytes_untouched() {
    // constructed: IccPowerOn, slot 0, seq 0, bPowerSelect 02h (3.0 V); the ATR is
    // 3B 80 80 01 01, five bytes, dwLength 5, bStatus 00h (ICC present and active)
    let on = h("62 00 00 00 00 00 00 02 00 00");
    let atr = h("80 05 00 00 00 00 00 00 00 00 3B 80 80 01 01");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(vec![Step::Out(on), Step::In(atr.clone())], &mut scratch);
    let mut out = [0xEEu8; 33];
    let n = r.power_on(PowerSelect::V3_0, &mut out).unwrap();
    assert_eq!(&out[..n], &[0x3B, 0x80, 0x80, 0x01, 0x01]);
    assert_eq!(out[n], 0xEE, "nothing past the ATR is written");
    r.usb().finish();
}

#[test]
fn power_on_with_automatic_voltage_sends_select_zero() {
    // constructed
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("62 00 00 00 00 00 00 00 00 00")),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x3B, 0x00])),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 33];
    assert_eq!(r.power_on(PowerSelect::Automatic, &mut out), Ok(2));
    r.usb().finish();
}

#[test]
fn an_atr_larger_than_the_buffer_is_an_error_not_a_truncation() {
    // constructed
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("62 00 00 00 00 00 00 00 00 00")),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[1, 2, 3, 4, 5])),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 4];
    assert_eq!(
        r.power_on(PowerSelect::Automatic, &mut out),
        Err(Error::ResponseTooLarge {
            needed: 5,
            capacity: 4
        })
    );
}

#[test]
fn power_off_and_slot_status_report_icc_and_clock_state() {
    // constructed: IccPowerOff seq 0 answered by SlotStatus bStatus 01h (present, inactive);
    // GetSlotStatus seq 1 answered by SlotStatus bStatus 00h, bClockStatus 02h (stopped, state H)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("63 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 01 00 00")),
            Step::Out(h("65 00 00 00 00 00 01 00 00 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 02")),
        ],
        &mut scratch,
    );
    let off = r.power_off().unwrap();
    assert_eq!(off.icc_status, IccStatus::PresentInactive);
    assert_eq!(off.clock_status, ClockStatus::Running);
    let st = r.slot_status().unwrap();
    assert_eq!(st.icc_status, IccStatus::PresentActive);
    assert_eq!(st.clock_status, ClockStatus::StoppedHigh);
    r.usb().finish();
}

#[test]
fn the_slot_number_is_sent_in_every_command() {
    // constructed: bMaxSlotIndex 1, slot 1: bSlot (offset 5) is 01h
    let cfg = common::blob_with_class(&class_with(common::OFF_MAX_SLOT_INDEX, &[1]));
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out(h("65 00 00 00 00 01 00 00 00 00")),
            Step::In(h("81 00 00 00 00 01 00 00 00 00")),
        ]),
        &cfg,
        &mut scratch,
    )
    .unwrap();
    r.set_slot(1).unwrap();
    r.slot_status().unwrap();
    r.usb().finish();
}

// ---- the APDU exchange through apdu_exchange::exchange ------------------------------------

#[test]
fn a_select_through_exchange_is_one_xfrblock_and_one_datablock() {
    // constructed: SELECT 00 A4 04 00 09 <AID> 00, Le 256 encoded short as a final 00.
    // XfrBlock: 6F, dwLength 15 = 0Fh, slot 0, seq 0, bBWI 0, wLevelParameter 0000h.
    // DataBlock: 80, dwLength 6, slot 0, seq 0, bStatus 00h, bError 00h, bChain 00h,
    // abData 4F 02 AA BB 90 00.
    let apdu = h("00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00");
    let out_msg = cat(&[&h("6F 0F 00 00 00 00 00 00 00 00"), &apdu]);
    assert_eq!(out_msg, xfr(0, 0, 0, &apdu));
    let in_msg = h("80 06 00 00 00 00 00 00 00 00 4F 02 AA BB 90 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(vec![Step::Out(out_msg), Step::In(in_msg)], &mut scratch);

    let cmd = Apdu::new(0x00, 0xA4, 0x04, 0x00)
        .with_data(&AID)
        .with_le(256);
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 64]);
    let reply = exchange(
        &mut r,
        &cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(reply.data, [0x4F, 0x02, 0xAA, 0xBB]);
    assert!(reply.status.is_success());
    r.usb().finish();
}

#[test]
fn a_61xx_that_reaches_exchange_is_not_followed_because_the_reader_resolves() {
    // constructed: at the APDU level the reader performs GET RESPONSE (CCID 1.1 §7.3), so
    // reader_resolves is true and exchange sends no second command, even for a 61 xx answer
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x61, 0x10])),
        ],
        &mut scratch,
    );
    assert!(Transmit::capabilities(&r).reader_resolves);
    let cmd = Apdu::new(0x00, 0xCA, 0x5F, 0xC1).with_le(256);
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 64]);
    let reply = exchange(
        &mut r,
        &cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(reply.status.sw1(), 0x61);
    r.usb().finish();
}

// ---- time extension -----------------------------------------------------------------------

#[test]
fn a_time_extension_is_followed_by_the_final_answer() {
    // constructed from the §7.3 T=0 case 3 sequence: bStatus 80h (time extension), bError 01h,
    // dwLength 0, then the final DataBlock with the same bSeq and abData 90 00
    let apdu = h("00 20 00 80 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 00 00 00 00 00 00 80 01 00")),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
    assert_eq!(&resp[..2], &[0x90, 0x00]);
    r.usb().finish();
}

#[test]
fn a_time_extension_is_not_an_error_and_not_the_answer() {
    // constructed: the same exchange through exchange(), with TWO extensions; the multiplier in
    // bError does not matter to the host
    let apdu = h("00 20 00 80");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 00 00 00 00 00 00 80 03 00")),
            Step::In(h("80 00 00 00 00 00 00 80 03 00")),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 63 C2")),
        ],
        &mut scratch,
    );
    let cmd = Apdu::new(0x00, 0x20, 0x00, 0x80);
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 8]);
    let reply = exchange(
        &mut r,
        &cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(reply.status.sw1(), 0x63);
    r.usb().finish();
}

#[test]
fn the_time_extension_bound_is_exact() {
    // constructed: with a bound of 2, two extensions succeed and a third is refused
    let apdu = h("00 20 00 80 00");
    let ext = h("80 00 00 00 00 00 00 80 01 00");
    let fin = h("80 02 00 00 00 00 00 00 00 00 90 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(ext.clone()),
            Step::In(ext.clone()),
            Step::In(fin),
        ],
        &mut scratch,
    );
    r.set_max_time_extensions(2);
    let mut resp = [0u8; 258];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));

    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(ext.clone()),
            Step::In(ext.clone()),
            Step::In(ext),
        ],
        &mut scratch,
    );
    r.set_max_time_extensions(2);
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::TimeExtensionLimit { limit: 2 })
    );
    r.usb().finish();
}

#[test]
fn a_bound_of_zero_refuses_the_first_extension() {
    // constructed
    let apdu = h("00 20 00 80 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 00 00 00 00 00 00 80 01 00")),
        ],
        &mut scratch,
    );
    r.set_max_time_extensions(0);
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::TimeExtensionLimit { limit: 0 })
    );
}

#[test]
fn a_time_extension_with_the_wrong_seq_is_still_a_seq_error() {
    // constructed: the echo check applies to every Bulk-IN message, extension or not
    let apdu = h("00 20 00 80 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 00 00 00 00 00 07 80 01 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::SeqMismatch {
            expected: 0,
            got: 7
        })
    );
}

// ---- bSlot and bSeq -----------------------------------------------------------------------

#[test]
fn a_response_with_the_wrong_seq_is_refused() {
    // constructed: the command carries bSeq 00h, the response says 01h
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::SeqMismatch {
            expected: 0,
            got: 1
        })
    );
}

#[test]
fn a_response_with_the_wrong_slot_is_refused() {
    // constructed: the command is for slot 00h, the response says slot 01h
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 01 00 00 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::SlotMismatch {
            expected: 0,
            got: 1
        })
    );
}

#[test]
fn the_slot_is_checked_before_the_seq() {
    // constructed: both wrong; the slot error is reported
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 01 09 00 00 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(r.slot_status(), Err(Error::SlotMismatch { .. })));
}

#[test]
fn bseq_increments_per_command_and_wraps_after_ff() {
    // constructed: 258 GetSlotStatus commands; the 256th carries bSeq FFh, the 257th 00h again
    let mut steps = Vec::new();
    for i in 0..258u32 {
        let seq = u8::try_from(i % 256).unwrap();
        steps.push(Step::Out(cat(&[
            &h("65 00 00 00 00 00"),
            &[seq],
            &h("00 00 00"),
        ])));
        steps.push(Step::In(slot_status(0, seq, 0x00, 0, 0)));
    }
    let mut scratch = [0u8; 300];
    let mut r = short_reader(steps, &mut scratch);
    for _ in 0..258 {
        r.slot_status().unwrap();
    }
    assert_eq!(r.next_seq(), 2);
    let sent = r.usb().sent.clone();
    assert_eq!(sent[0], h("65 00 00 00 00 00 00 00 00 00"));
    assert_eq!(sent[255], h("65 00 00 00 00 00 FF 00 00 00"));
    assert_eq!(sent[256], h("65 00 00 00 00 00 00 00 00 00"));
    assert_eq!(sent[257], h("65 00 00 00 00 00 01 00 00 00"));
    r.usb().finish();
}

#[test]
fn a_failed_command_still_consumes_its_seq() {
    // constructed: the next command after a failure carries the next bSeq, not the same one
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 41 FE 00")),
            Step::Out(h("65 00 00 00 00 00 01 00 00 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
        ],
        &mut scratch,
    );
    assert!(r.slot_status().is_err());
    assert!(r.slot_status().is_ok());
    r.usb().finish();
}

// ---- failures -----------------------------------------------------------------------------

#[test]
fn a_failed_status_carries_the_slot_error_code() {
    // constructed: bStatus 41h = bmCommandStatus 1 (failed) with bmICCStatus 1 (present, inactive),
    // bError FEh = ICC_MUTE (CCID 1.1 Table 6.2-2)
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 00 00 00 00 00 00 41 FE 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::CommandFailed {
            status: SlotStatus(0x41),
            error: SlotError(0xFE),
            kind: ErrorKind::IccMute,
        })
    );
}

#[test]
fn a_bad_parameter_index_keeps_its_value() {
    // constructed: bError 05h is "slot does not exist" (the index of bSlot, §6.2.7); no ICC: 42h
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 42 05 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::CommandFailed {
            status: SlotStatus(0x42),
            error: SlotError(5),
            kind: ErrorKind::BadParameterIndex(5),
        })
    );
}

#[test]
fn the_reserved_command_status_is_its_own_error() {
    // constructed: bStatus C0h, bmCommandStatus 3
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 C0 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::ReservedCommandStatus(SlotStatus(0xC0)))
    );
}

#[test]
fn a_response_of_the_wrong_type_is_refused() {
    // constructed: a SlotStatus (81h) answers an XfrBlock, which wants a DataBlock (80h)
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::UnexpectedMessage {
            expected: 0x80,
            got: 0x81
        })
    );
}

#[test]
fn a_transport_error_mid_exchange_is_carried_through_exchange_unchanged() {
    // constructed: the command goes out, the Bulk-IN read fails with MockError(7)
    let apdu = h("00 CA 5F C1");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![Step::Out(xfr(0, 0, 0, &apdu)), Step::InFail(MockError(7))],
        &mut scratch,
    );
    let cmd = Apdu::new(0x00, 0xCA, 0x5F, 0xC1);
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 8]);
    let err = exchange(
        &mut r,
        &cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap_err();
    assert_eq!(
        err,
        apdu_exchange::Error::Transport(Error::Transport(MockError(7)))
    );
}

#[test]
fn a_bulk_out_failure_is_carried_through_unchanged() {
    // constructed
    let mut scratch = [0u8; 300];
    let mut r = short_reader(vec![Step::OutFail(MockError(3))], &mut scratch);
    assert_eq!(r.slot_status(), Err(Error::Transport(MockError(3))));
}

#[test]
fn a_transport_that_claims_more_than_the_buffer_is_refused() {
    // constructed: the pipe reports 400 bytes into a 300 byte scratch buffer
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::InClaim(400),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::TransportLength {
            reported: 400,
            capacity: 300
        })
    );
}

// ---- short packets and zero-length packets ------------------------------------------------

#[test]
fn one_stray_zero_length_transfer_before_the_message_is_skipped() {
    // constructed: the ZLP that follows a Bulk-IN message of a multiple of the packet size
    // (CCID 1.1 §3.1.3), handed over by the backend as a transfer of length 0
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(vec![]),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
        ],
        &mut scratch,
    );
    assert!(r.slot_status().is_ok());
    r.usb().finish();
}

#[test]
fn two_zero_length_transfers_in_a_row_are_an_error() {
    // constructed
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(vec![]),
            Step::In(vec![]),
        ],
        &mut scratch,
    );
    assert_eq!(r.slot_status(), Err(Error::ZeroLengthTransfer));
}

#[test]
fn a_header_cut_short_is_an_interrupted_response() {
    // constructed: five bytes of a header, then the transfer ends (CCID 1.1 §6.2.7)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::Interrupted {
            needed: 10,
            have: 5
        })
    );
}

#[test]
fn a_payload_cut_short_is_an_interrupted_response() {
    // constructed: dwLength 5 but only 3 bytes of abData arrive
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(h("80 05 00 00 00 00 00 00 00 00 01 02 03")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::Interrupted {
            needed: 15,
            have: 13
        })
    );
}

#[test]
fn a_message_longer_than_its_dwlength_is_a_frame_error() {
    // constructed: one trailing byte after a complete SlotStatus
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 00 FF")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.slot_status(),
        Err(Error::Frame(ccid_proto::Error::TrailingBytes { extra: 1 }))
    );
}

// ---- sizes --------------------------------------------------------------------------------

#[test]
fn an_apdu_larger_than_the_message_length_minus_ten_is_refused_unsent() {
    // constructed: dwMaxCCIDMessageLength 64 leaves 54 bytes; a 55 byte command goes nowhere
    let cfg = blob_features_max(0x0002_00BE, 64);
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(Script::new(vec![]), &cfg, &mut scratch).unwrap();
    let apdu = [0x80u8; 55];
    let mut resp = [0u8; 54];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::CommandTooLarge {
            needed: 55,
            max: 54
        })
    );
    r.usb().finish();
}

#[test]
fn an_apdu_of_exactly_the_message_length_minus_ten_is_sent() {
    // constructed: 54 bytes at dwMaxCCIDMessageLength 64: the XfrBlock is 64 bytes, dwLength 54
    // = 36h
    let cfg = blob_features_max(0x0002_00BE, 64);
    let apdu = [0x80u8; 54];
    let out = cat(&[&h("6F 36 00 00 00 00 00 00 00 00"), &apdu]);
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out(out),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
        ]),
        &cfg,
        &mut scratch,
    )
    .unwrap();
    let mut resp = [0u8; 54];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
    r.usb().finish();
}

#[test]
fn a_response_larger_than_the_callers_buffer_is_an_error() {
    // constructed: 6 data bytes into a 4 byte buffer
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[1, 2, 3, 4, 0x90, 0x00])),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 4];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::ResponseTooLarge {
            needed: 6,
            capacity: 4
        })
    );
}

#[test]
fn a_scratch_buffer_too_small_for_the_command_is_reported() {
    // constructed: a 15 byte XfrBlock into a 12 byte scratch buffer
    let apdu = h("00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00");
    let mut scratch = [0u8; 12];
    let mut r = short_reader(vec![], &mut scratch);
    let mut resp = [0u8; 258];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::BufferTooSmall {
            needed: 25,
            capacity: 12
        })
    );
}

#[test]
fn bchainparameter_is_ignored_below_extended_level() {
    // constructed: at short APDU level the byte is RFU (CCID 1.1 §6.2.1); a 01h there does not
    // start a chain
    let apdu = h("00 CA 5F C1 00");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, &[0x90, 0x00])),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 258];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
}

// ---- extended APDU level: chaining --------------------------------------------------------

/// constructed: `n` bytes of the pattern i mod 251.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn an_extended_command_that_fits_one_message_uses_level_0000() {
    // constructed: 100 bytes at extended level with room for 261
    let apdu = pattern(100);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(cat(&[&h("6F 64 00 00 00 00 00 00 00 00"), &apdu])),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
    r.usb().finish();
}

#[test]
fn an_extended_command_larger_than_one_message_goes_out_in_chained_blocks() {
    // constructed from the CCID 1.1 §6.1.4 table and the T=0 case 4 chain example of §7.3: with
    // dwMaxCCIDMessageLength 271 a block carries 261 bytes. A 600 byte command is 261 + 261 + 78:
    // wLevelParameter 0001h (begins, continues), 0003h (continues, more follow), 0002h (continues,
    // ends). Each block has its own bSeq; the reader answers 10h (send the next block) to the
    // first two and finally 00h with SW 90 00.
    let apdu = pattern(600);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0001, &apdu[..261])),
            Step::In(h("80 00 00 00 00 00 00 00 00 10")),
            Step::Out(xfr(0, 1, 0x0003, &apdu[261..522])),
            Step::In(h("80 00 00 00 00 00 01 00 00 10")),
            Step::Out(xfr(0, 2, 0x0002, &apdu[522..])),
            Step::In(h("80 02 00 00 00 00 02 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
    let sent = r.usb().sent.clone();
    // literal headers, independent of the encoder
    assert_eq!(sent[0][..10], h("6F 05 01 00 00 00 00 00 01 00"));
    assert_eq!(sent[1][..10], h("6F 05 01 00 00 00 01 00 03 00"));
    assert_eq!(sent[2][..10], h("6F 4E 00 00 00 00 02 00 02 00"));
    assert_eq!(sent[0][10..], apdu[..261]);
    assert_eq!(sent[2][10..], apdu[522..]);
    r.usb().finish();
}

#[test]
fn the_block_size_is_also_limited_by_the_scratch_buffer() {
    // constructed: a 100 byte scratch buffer leaves 90 data bytes per block: 200 = 90 + 90 + 20
    let apdu = pattern(200);
    let mut scratch = [0u8; 100];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0001, &apdu[..90])),
            Step::In(h("80 00 00 00 00 00 00 00 00 10")),
            Step::Out(xfr(0, 1, 0x0003, &apdu[90..180])),
            Step::In(h("80 00 00 00 00 00 01 00 00 10")),
            Step::Out(xfr(0, 2, 0x0002, &apdu[180..])),
            Step::In(h("80 02 00 00 00 00 02 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 10];
    assert_eq!(r.transmit(&apdu, &mut resp), Ok(2));
    r.usb().finish();
}

#[test]
fn a_chained_command_block_answered_with_data_is_refused() {
    // constructed: the reader answers the first block with chain 00h instead of 10h
    let apdu = pattern(600);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0001, &apdu[..261])),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::UnexpectedChain { chain: 0 })
    );
}

#[test]
fn a_response_in_several_blocks_is_joined() {
    // constructed from the §7.3 example: DataBlock bChainParameter 01h (begins, continues), the
    // host sends an empty XfrBlock with wLevelParameter 0010h, DataBlock 03h (continues, more
    // follow), again 0010h, DataBlock 02h (continues, ends). 100 + 100 + 52 bytes.
    let apdu = h("00 CB 3F FF 05 5C 03 7F 61 10");
    let body = pattern(250);
    let (first, second, third) = (&body[..100], &body[100..200], &body[200..]);
    let c_with_sw = cat(&[third, &[0x90, 0x00]]);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0000, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, first)),
            Step::Out(xfr(0, 1, 0x0010, &[])),
            Step::In(data_block(0, 1, 0x00, 0, 0x03, second)),
            Step::Out(xfr(0, 2, 0x0010, &[])),
            Step::In(data_block(0, 2, 0x00, 0, 0x02, &c_with_sw)),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    let n = r.transmit(&apdu, &mut resp).unwrap();
    assert_eq!(n, 252);
    assert_eq!(&resp[..250], &body[..]);
    assert_eq!(&resp[250..252], &[0x90, 0x00]);
    let sent = r.usb().sent.clone();
    assert_eq!(sent[1], h("6F 00 00 00 00 00 01 00 10 00"));
    assert_eq!(sent[2], h("6F 00 00 00 00 00 02 00 10 00"));
    r.usb().finish();
}

#[test]
fn an_empty_continuing_response_block_is_refused() {
    // constructed: a DataBlock that begins a response and continues, but carries no data
    let apdu = h("00 CB 3F FF 00");
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0000, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, &[])),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    assert_eq!(r.transmit(&apdu, &mut resp), Err(Error::EmptyChainBlock));
}

#[test]
fn a_continuation_without_a_beginning_is_refused() {
    // constructed: chain 03h as the first block of a response
    let apdu = h("00 CB 3F FF 00");
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(xfr(0, 0, 0x0000, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0x03, &[1])),
        ],
        &mut scratch,
    );
    let mut resp = [0u8; 300];
    assert_eq!(
        r.transmit(&apdu, &mut resp),
        Err(Error::UnexpectedChain { chain: 3 })
    );
}

// ---- the descriptor blob end to end -------------------------------------------------------

#[test]
fn the_shared_blob_builds_a_reader_that_powers_on_and_selects() {
    // constructed: the 93 byte blob, then IccPowerOn (seq 0) and a SELECT through exchange
    // (seq 1), 15 + 10 = 25 byte XfrBlock, dwLength 0Fh
    let apdu = h("00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00");
    let mut scratch = [0u8; 271];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out(h("62 00 00 00 00 00 00 00 00 00")),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 3B 00")),
            Step::Out(cat(&[&h("6F 0F 00 00 00 00 01 00 00 00"), &apdu])),
            Step::In(h("80 02 00 00 00 00 01 00 00 00 90 00")),
        ]),
        &blob(),
        &mut scratch,
    )
    .unwrap();
    let mut atr = [0u8; 33];
    assert_eq!(r.power_on(PowerSelect::Automatic, &mut atr), Ok(2));
    let cmd = Apdu::new(0x00, 0xA4, 0x04, 0x00)
        .with_data(&AID)
        .with_le(256);
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 8]);
    let reply = exchange(
        &mut r,
        &cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap();
    assert!(reply.status.is_success());
    r.usb().finish();
}

// ---- the optional pipes -------------------------------------------------------------------

#[test]
fn abort_sends_the_control_request_then_the_bulk_abort_and_waits_for_the_slot_status() {
    // constructed from CCID 1.1 §5.3.1 and §6.1.13: after one command (seq 0) the abort carries
    // seq 1. Control setup: bmRequestType 21h, bRequest 01h, wValue = bSeq (high) and bSlot (low)
    // = 0100h, wIndex 0000h (interface 0), wLength 0000h. Then Bulk-OUT Abort (72h, dwLength 0,
    // slot 0, seq 1). A late answer of the earlier command (seq 0, CMD_ABORTED) is discarded; the
    // SlotStatus with seq 1 ends the abort.
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("65 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
            Step::Control(h("21 01 00 01 00 00 00 00").try_into().unwrap()),
            Step::Out(h("72 00 00 00 00 00 01 00 00 00")),
            Step::In(h("80 00 00 00 00 00 00 41 FF 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
        ],
        &mut scratch,
    );
    r.slot_status().unwrap();
    r.abort().unwrap();
    // the Abort used bSeq 1, so the next command carries 2
    assert_eq!(r.next_seq(), 2);
    r.usb().finish();
}

#[test]
fn an_abort_that_is_never_acknowledged_is_an_error() {
    // constructed: only answers for other seqs arrive
    let mut steps = vec![
        Step::Control(h("21 01 00 00 00 00 00 00").try_into().unwrap()),
        Step::Out(h("72 00 00 00 00 00 00 00 00 00")),
    ];
    for _ in 0..5 {
        steps.push(Step::In(h("80 00 00 00 00 00 09 41 FF 00")));
    }
    let mut scratch = [0u8; 300];
    let mut r = short_reader(steps, &mut scratch);
    assert_eq!(r.abort(), Err(Error::AbortNotAcknowledged));
}

#[test]
fn an_interrupted_partial_response_during_an_abort_is_discarded() {
    // constructed from CCID 1.1 §5.3.1 (a reader may send an "interrupted" partial response after
    // the ABORT request; the host discards responses until the matching SlotStatus). Abort is
    // seq 0. First a DataBlock header announcing 4 bytes with 2 delivered, then 5 bytes of a
    // header, then the SlotStatus with seq 0.
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Control(h("21 01 00 00 00 00 00 00").try_into().unwrap()),
            Step::Out(h("72 00 00 00 00 00 00 00 00 00")),
            Step::In(h("80 04 00 00 00 00 09 00 00 00 AA BB")),
            Step::In(h("81 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(r.abort(), Ok(()));
    r.usb().finish();
}

#[test]
fn an_abort_answered_with_a_failure_carries_the_raw_error() {
    // constructed from CCID 1.1 §6.1.13 (the Abort's SlotStatus may fail; the table lists bError
    // 00h "command not supported"): bStatus 40h = failed, ICC present and active
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Control(h("21 01 00 00 00 00 00 00").try_into().unwrap()),
            Step::Out(h("72 00 00 00 00 00 00 00 00 00")),
            Step::In(h("81 00 00 00 00 00 00 40 00 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.abort(),
        Err(Error::CommandFailed {
            status: SlotStatus(0x40),
            error: SlotError(0),
            ..
        })
    ));
}

#[test]
fn an_interrupt_message_is_parsed_and_a_timeout_is_none() {
    // constructed: NotifySlotChange 50h with bmSlotICCState 03h (slot 0 present and changed), then
    // a timeout
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![Step::Interrupt(Some(h("50 03"))), Step::Interrupt(None)],
        &mut scratch,
    );
    let mut buf = [0u8; 8];
    match r.read_interrupt(&mut buf).unwrap() {
        Some(Interrupt::NotifySlotChange(c)) => assert!(c.present(0) && c.changed(0)),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(r.read_interrupt(&mut buf), Ok(None));
}
