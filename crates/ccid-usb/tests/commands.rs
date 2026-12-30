//! The commands, byte for byte, against a scripted pipe. Every message is `constructed` (CCID 1.1
//! has no hex dumps): the literal strings were assembled from the layout tables of §6.1 and §6.2,
//! the rest is built with the `proto` encoder so that a wrong offset shared by both sides
//! cannot hide behind the encoder alone.

mod common;

use apdu_core::Command as Apdu;
use apdu_exchange::{Buffers, Policy, Transmit, exchange};
use ccid_usb::proto::{
    ClockCommand, ClockStatus, ClockStop, ErrorKind, IccStatus, Interrupt, PowerSelect,
    ProtocolParameters, SlotError, SlotStatus, T0ApduChanges, T0Parameters, T1Parameters,
};
use ccid_usb::{DataRateAndClock, Error, Reader, SlotEvent, SlotReport};
use common::{
    MockError, OFF_MAX_SLOT_INDEX, Script, Step, blob, blob_features_max, blob_with_class, cat,
    class_with, data_block, h, slot_status, xfr,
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
fn a_61xx_an_apdu_level_reader_passes_on_is_followed_by_the_host() {
    // constructed: a T=1 card's APDU is carried unchanged (ISO/IEC 7816-3:2006 §12.3.5), so its
    // 61 xx arrives and exchange sends GET RESPONSE
    let apdu = h("00 CA 5F C1 00");
    let more = h("00 C0 00 00 02");
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(xfr(0, 0, 0, &apdu)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0xAA, 0x61, 0x02])),
            Step::Out(xfr(0, 1, 0, &more)),
            Step::In(data_block(0, 1, 0x00, 0, 0, &[0xBB, 0xCC, 0x90, 0x00])),
        ],
        &mut scratch,
    );
    assert!(!Transmit::capabilities(&r).reader_resolves);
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
    assert_eq!(reply.data, [0xAA, 0xBB, 0xCC]);
    assert!(reply.status.is_success());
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
        Err(Error::Frame(ccid_usb::proto::Error::TrailingBytes {
            extra: 1
        }))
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

// ---- GetParameters, ResetParameters, SetParameters, Escape, IccClock ----------------------

/// constructed: the T=1 structure `11 10 00 45 00 20 00` (FI/DI 11h, LRC direct, guard 0, BWI 4
/// CWI 5, clock stop not allowed, IFSC 32, NAD 0), seven bytes as in CCID 1.1 §6.2.3.
fn t1_structure() -> ProtocolParameters {
    ProtocolParameters::T1(T1Parameters {
        findex_dindex: 0x11,
        tcck_st1: 0x10,
        guard_time: 0x00,
        waiting_integers: 0x45,
        clock_stop: ClockStop::NotAllowed,
        ifsc: 0x20,
        nad: 0x00,
    })
}

/// constructed: the T=0 structure `11 00 00 0A 01` (WI 10, clock stop with signal low).
fn t0_structure() -> ProtocolParameters {
    ProtocolParameters::T0(T0Parameters {
        findex_dindex: 0x11,
        tcck_st0: 0x00,
        guard_time: 0x00,
        waiting_integer: 0x0A,
        clock_stop: ClockStop::Low,
    })
}

#[test]
fn get_parameters_returns_the_t1_structure() {
    // constructed from CCID 1.1 §6.1.5 and §6.2.3: GetParameters 6Ch, dwLength 0, slot 0, seq 0;
    // Parameters 82h, dwLength 7, bProtocolNum 01h at offset 9, then the structure
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6C 00 00 00 00 00 00 00 00 00")),
            Step::In(h("82 07 00 00 00 00 00 00 00 01 11 10 00 45 00 20 00")),
        ],
        &mut scratch,
    );
    assert_eq!(r.get_parameters(), Ok(Some(t1_structure())));
    r.usb().finish();
}

#[test]
fn get_parameters_returns_the_t0_structure_and_none_without_one() {
    // constructed: dwLength 5 and bProtocolNum 00h is T=0; the second answer has dwLength 0 (no
    // structure, §6.2.3) and is None
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6C 00 00 00 00 00 00 00 00 00")),
            Step::In(h("82 05 00 00 00 00 00 00 00 00 11 00 00 0A 01")),
            Step::Out(h("6C 00 00 00 00 00 01 00 00 00")),
            Step::In(h("82 00 00 00 00 00 01 00 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(r.get_parameters(), Ok(Some(t0_structure())));
    assert_eq!(r.get_parameters(), Ok(None));
    r.usb().finish();
}

#[test]
fn reset_parameters_sends_6dh_and_returns_the_defaults() {
    // constructed from CCID 1.1 §6.1.6: ResetParameters 6Dh, seq 0, answered by Parameters
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6D 00 00 00 00 00 00 00 00 00")),
            Step::In(h("82 05 00 00 00 00 00 00 00 00 11 00 00 0A 01")),
        ],
        &mut scratch,
    );
    assert_eq!(r.reset_parameters(), Ok(Some(t0_structure())));
    r.usb().finish();
}

#[test]
fn a_reader_without_reset_parameters_answers_command_not_supported() {
    // constructed from CCID 1.1 §6.2.3: bmCommandStatus 1, bError 00h, dwLength 0 (bStatus 40h:
    // failed, ICC present and active)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6D 00 00 00 00 00 00 00 00 00")),
            Step::In(h("82 00 00 00 00 00 00 40 00 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.reset_parameters(),
        Err(Error::CommandFailed {
            status: SlotStatus(0x40),
            error: SlotError(0),
            ..
        })
    ));
}

#[test]
fn set_parameters_sends_the_structure_and_returns_what_the_reader_reports() {
    // constructed from CCID 1.1 §6.1.7: SetParameters 61h, dwLength 5 (T=0) at seq 0, bProtocolNum
    // 00h at offset 7, two RFU bytes, the structure at offset 10; then T=1, dwLength 7, bProtocolNum
    // 01h at seq 1. The T=0 answer reports WI 0Ah; the T=1 answer reports IFSC 20h.
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("61 05 00 00 00 00 00 00 00 00 11 00 00 0A 01")),
            Step::In(h("82 05 00 00 00 00 00 00 00 00 11 00 00 0A 01")),
            Step::Out(h("61 07 00 00 00 00 01 01 00 00 11 10 00 45 00 20 00")),
            Step::In(h("82 07 00 00 00 00 01 00 00 01 11 10 00 45 00 20 00")),
        ],
        &mut scratch,
    );
    assert_eq!(r.set_parameters(t0_structure()), Ok(Some(t0_structure())));
    assert_eq!(r.set_parameters(t1_structure()), Ok(Some(t1_structure())));
    r.usb().finish();
}

#[test]
fn a_refused_parameter_carries_the_offset_of_the_offending_one() {
    // constructed from CCID 1.1 §6.2.3: bmCommandStatus 1 and bError 0Fh, the message offset of
    // bIFSC (15), with the unchanged settings attached (dwLength 7, bIFSC 20h, not the FFh asked)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("61 07 00 00 00 00 00 01 00 00 11 10 00 45 00 FF 00")),
            Step::In(h("82 07 00 00 00 00 00 40 0F 01 11 10 00 45 00 20 00")),
        ],
        &mut scratch,
    );
    let refused = ProtocolParameters::T1(T1Parameters {
        ifsc: 0xFF,
        ..match t1_structure() {
            ProtocolParameters::T1(p) => p,
            ProtocolParameters::T0(_) => unreachable!(),
        }
    });
    assert_eq!(
        r.set_parameters(refused),
        Err(Error::ParametersRefused {
            status: SlotStatus(0x40),
            error: SlotError(0x0F),
            kind: ErrorKind::BadParameterIndex(0x0F),
            current: t1_structure(),
        })
    );
    r.usb().finish();
}

#[test]
fn escape_sends_the_bytes_untouched_and_returns_the_answer_untouched() {
    // constructed from CCID 1.1 §6.1.8 and §6.2.4: Escape 6Bh, dwLength 3, three RFU bytes, abData
    // at offset 10; the answer 83h has dwLength 2 and a reserved byte at offset 9 (00h)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6B 03 00 00 00 00 00 00 00 00 DE AD BE")),
            Step::In(h("83 02 00 00 00 00 00 00 00 00 CA FE")),
        ],
        &mut scratch,
    );
    let mut out = [0xEEu8; 8];
    let n = r.escape(&[0xDE, 0xAD, 0xBE], &mut out).unwrap();
    assert_eq!(&out[..n], &[0xCA, 0xFE]);
    assert_eq!(out[n], 0xEE, "nothing past the answer is written");
    r.usb().finish();
}

#[test]
fn an_escape_larger_than_the_message_length_minus_ten_is_refused_unsent() {
    // constructed: dwMaxCCIDMessageLength 271 leaves 261 bytes; 262 is refused with nothing on
    // the wire (the empty script would panic on any send) and consumes no bSeq; 261 is sent
    let mut scratch = [0u8; 300];
    let mut steps = vec![Step::Out(cat(&[
        &h("6B 05 01 00 00 00 00 00 00 00"),
        &[0x55; 261],
    ]))];
    steps.push(Step::In(h("83 00 00 00 00 00 00 00 00 00")));
    let mut r = short_reader(steps, &mut scratch);
    let mut out = [0u8; 4];
    assert_eq!(
        r.escape(&[0x55; 262], &mut out),
        Err(Error::CommandTooLarge {
            needed: 262,
            max: 261
        })
    );
    assert_eq!(r.next_seq(), 0);
    assert_eq!(r.escape(&[0x55; 261], &mut out), Ok(0));
    r.usb().finish();
}

#[test]
fn an_escape_answer_larger_than_the_buffer_is_an_error_not_a_truncation() {
    // constructed
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6B 00 00 00 00 00 00 00 00 00")),
            Step::In(h("83 03 00 00 00 00 00 00 00 00 01 02 03")),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 2];
    assert_eq!(
        r.escape(&[], &mut out),
        Err(Error::ResponseTooLarge {
            needed: 3,
            capacity: 2
        })
    );
}

#[test]
fn a_manufacturer_error_of_an_escape_is_carried_raw() {
    // constructed from CCID 1.1 §6.1.8 (error table: "Manufacturer Specific Error Condition"):
    // bStatus 40h, bError A5h (a value in the manufacturer range)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6B 01 00 00 00 00 00 00 00 00 01")),
            Step::In(h("83 00 00 00 00 00 00 40 A5 00")),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 4];
    assert!(matches!(
        r.escape(&[1], &mut out),
        Err(Error::CommandFailed {
            status: SlotStatus(0x40),
            error: SlotError(0xA5),
            ..
        })
    ));
}

#[test]
fn icc_clock_stops_and_restarts_and_reports_the_clock_state() {
    // constructed from CCID 1.1 §6.1.9 and §6.2.2: IccClock 6Eh, bClockCommand at offset 7:
    // 01h stops (answer bClockStatus 01h, stopped low), 00h restarts (answer 00h, running)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6E 00 00 00 00 00 00 01 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 01")),
            Step::Out(h("6E 00 00 00 00 00 01 00 00 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
        ],
        &mut scratch,
    );
    let stopped = r.icc_clock(ClockCommand::Stop).unwrap();
    assert_eq!(stopped.clock_status, ClockStatus::StoppedLow);
    assert_eq!(stopped.icc_status, IccStatus::PresentActive);
    let running = r.icc_clock(ClockCommand::Restart).unwrap();
    assert_eq!(running.clock_status, ClockStatus::Running);
    r.usb().finish();
}

#[test]
fn a_clock_stop_on_a_card_that_is_not_there_is_a_failure() {
    // constructed from CCID 1.1 §6.1.9: bmICCStatus 2, bmCommandStatus 1, bError FEh (ICC_MUTE)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6E 00 00 00 00 00 00 01 00 00")),
            Step::In(h("81 00 00 00 00 00 00 42 FE 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.icc_clock(ClockCommand::Stop),
        Err(Error::CommandFailed {
            status: SlotStatus(0x42),
            error: SlotError(0xFE),
            ..
        })
    ));
}

#[test]
fn the_other_commands_follow_the_slot_and_seq_echo_and_the_type_check() {
    // constructed: bMaxSlotIndex 1, slot 1. GetParameters is answered with the wrong slot (a
    // SlotMismatch), then an Escape with the wrong seq (a SeqMismatch, seq 1 expected), then
    // IccClock answered by a Parameters message (the wrong type).
    let cfg = common::blob_with_class(&class_with(common::OFF_MAX_SLOT_INDEX, &[1]));
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out(h("6C 00 00 00 00 01 00 00 00 00")),
            Step::In(h("82 00 00 00 00 00 00 00 00 00")),
            Step::Out(h("6B 00 00 00 00 01 01 00 00 00")),
            Step::In(h("83 00 00 00 00 01 07 00 00 00")),
            Step::Out(h("6E 00 00 00 00 01 02 01 00 00")),
            Step::In(h("82 00 00 00 00 01 02 00 00 00")),
        ]),
        &cfg,
        &mut scratch,
    )
    .unwrap();
    r.set_slot(1).unwrap();
    assert_eq!(
        r.get_parameters(),
        Err(Error::SlotMismatch {
            expected: 1,
            got: 0
        })
    );
    let mut out = [0u8; 4];
    assert_eq!(
        r.escape(&[], &mut out),
        Err(Error::SeqMismatch {
            expected: 1,
            got: 7
        })
    );
    assert!(matches!(
        r.icc_clock(ClockCommand::Stop),
        Err(Error::UnexpectedMessage { .. })
    ));
    r.usb().finish();
}

#[test]
fn a_time_extension_is_followed_for_the_other_commands_too() {
    // constructed from CCID 1.1 §6.2.6: an Escape answered first with bmCommandStatus 2 (bStatus
    // 80h, bError 01h, dwLength 0) and then with the real answer, same seq
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6B 00 00 00 00 00 00 00 00 00")),
            Step::In(h("83 00 00 00 00 00 00 80 01 00")),
            Step::In(h("83 01 00 00 00 00 00 00 00 00 77")),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 4];
    assert_eq!(r.escape(&[], &mut out), Ok(1));
    assert_eq!(out[0], 0x77);
    r.usb().finish();
}

// ---- GET_CLOCK_FREQUENCIES and GET_DATA_RATES (control-IN) --------------------------------

/// The class descriptor offsets of `bNumClockSupported` and `bNumDataRatesSupported`
/// (CCID 1.1 §5.1, offsets 18 and 27).
const OFF_NUM_CLOCKS: usize = 18;
const OFF_NUM_RATES: usize = 27;

/// constructed: the standard blob with both list counts set and the interface number replaced.
fn list_blob(clocks: u8, rates: u8, interface: u8) -> Vec<u8> {
    let mut class = class_with(OFF_NUM_CLOCKS, &[clocks]);
    class[OFF_NUM_RATES] = rates;
    let mut iface = common::if_ccid();
    iface[2] = interface;
    common::assemble(&[
        &iface,
        &class,
        &common::ep_bulk_out(),
        &common::ep_bulk_in(),
        &common::ep_int(),
    ])
}

fn list_reader(
    steps: Vec<Step>,
    clocks: u8,
    rates: u8,
    interface: u8,
    scratch: &mut [u8],
) -> Reader<'_, Script> {
    Reader::from_configuration(
        Script::new(steps),
        &list_blob(clocks, rates, interface),
        scratch,
    )
    .unwrap()
}

fn setup(bytes: &str) -> [u8; 8] {
    h(bytes).try_into().unwrap()
}

#[test]
fn the_descriptor_counts_reach_reader_info() {
    // constructed: counts 3 and 2 written at offsets 18 and 27 of the class descriptor
    let info = ccid_usb::ReaderInfo::from_configuration(&list_blob(3, 2, 0)).unwrap();
    assert_eq!(info.num_clocks_supported, 3);
    assert_eq!(info.num_data_rates_supported, 2);
    let plain = ccid_usb::ReaderInfo::from_configuration(&blob()).unwrap();
    assert_eq!(plain.num_clocks_supported, 0);
    assert_eq!(plain.num_data_rates_supported, 0);
}

#[test]
fn get_clock_frequencies_sends_the_class_request_and_decodes_the_dwords() {
    // constructed from CCID 1.1 §5.3.2: bmRequestType 10100001b = A1h, bRequest 02h, wValue 0000h,
    // wIndex = interface 0, wLength = 3 * 4 = 000Ch. The data stage is three double-words, little
    // endian (USB 2.0 §8.1): 4000 = 0FA0h, 8000 = 1F40h, 12000 = 2EE0h kHz.
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlIn(
            setup("A1 02 00 00 00 00 0C 00"),
            h("A0 0F 00 00 40 1F 00 00 E0 2E 00 00"),
        )],
        3,
        0,
        0,
        &mut scratch,
    );
    let mut out = [0xFFFF_FFFFu32; 5];
    assert_eq!(r.clock_frequencies_khz(&mut out), Ok(3));
    assert_eq!(out, [4000, 8000, 12000, 0xFFFF_FFFF, 0xFFFF_FFFF]);
    r.usb().finish();
}

#[test]
fn get_data_rates_sends_request_03h_with_the_interface_and_length() {
    // constructed from CCID 1.1 §5.3.3: bRequest 03h, wIndex = interface 1, wLength = 2 * 4 = 8.
    // 9600 = 2580h bps, 115200 = 1C200h bps.
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlIn(
            setup("A1 03 00 00 01 00 08 00"),
            h("80 25 00 00 00 C2 01 00"),
        )],
        0,
        2,
        1,
        &mut scratch,
    );
    let mut out = [0u32; 2];
    assert_eq!(r.data_rates_bps(&mut out), Ok(2));
    assert_eq!(out, [9600, 115_200]);
    r.usb().finish();
}

#[test]
fn a_list_the_descriptor_does_not_advertise_is_not_requested() {
    // CCID 1.1 §5.3.2, §5.3.3: count 00h means the request need not be supported; nothing is sent
    // (an empty script panics on any control request).
    let mut scratch = [0u8; 16];
    let mut r = list_reader(vec![], 0, 0, 0, &mut scratch);
    let mut out = [0u32; 4];
    assert_eq!(
        r.clock_frequencies_khz(&mut out),
        Err(Error::ListNotAdvertised)
    );
    assert_eq!(r.data_rates_bps(&mut out), Err(Error::ListNotAdvertised));
    r.usb().finish();
}

#[test]
fn an_output_array_shorter_than_the_announced_count_is_refused_unsent() {
    let mut scratch = [0u8; 16];
    let mut r = list_reader(vec![], 3, 0, 0, &mut scratch);
    let mut out = [0u32; 2];
    assert_eq!(
        r.clock_frequencies_khz(&mut out),
        Err(Error::ResponseTooLarge {
            needed: 12,
            capacity: 8
        })
    );
    r.usb().finish();
}

#[test]
fn a_scratch_buffer_too_small_for_the_data_stage_is_refused_unsent() {
    let mut scratch = [0u8; 8];
    let mut r = list_reader(vec![], 3, 0, 0, &mut scratch);
    let mut out = [0u32; 3];
    assert_eq!(
        r.clock_frequencies_khz(&mut out),
        Err(Error::BufferTooSmall {
            needed: 12,
            capacity: 8
        })
    );
    r.usb().finish();
}

#[test]
fn a_data_stage_that_is_not_whole_dwords_is_an_error() {
    // constructed: 6 bytes arrive where 8 were asked for
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlIn(
            setup("A1 02 00 00 00 00 08 00"),
            h("A0 0F 00 00 40 1F"),
        )],
        2,
        0,
        0,
        &mut scratch,
    );
    let mut out = [0u32; 2];
    assert_eq!(
        r.clock_frequencies_khz(&mut out),
        Err(Error::ListLength { received: 6 })
    );
    r.usb().finish();
}

#[test]
fn a_reader_that_sends_fewer_whole_dwords_yields_fewer_entries() {
    // constructed: 3 announced, 1 sent; this crate's tolerance, not the standard's rule
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlIn(
            setup("A1 02 00 00 00 00 0C 00"),
            h("A0 0F 00 00"),
        )],
        3,
        0,
        0,
        &mut scratch,
    );
    let mut out = [7u32; 3];
    assert_eq!(r.clock_frequencies_khz(&mut out), Ok(1));
    assert_eq!(out, [4000, 7, 7]);
    r.usb().finish();
}

#[test]
fn a_stalled_list_request_is_carried_through_unchanged() {
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlInFail(
            setup("A1 03 00 00 00 00 04 00"),
            MockError(9),
        )],
        0,
        1,
        0,
        &mut scratch,
    );
    let mut out = [0u32; 1];
    assert_eq!(
        r.data_rates_bps(&mut out),
        Err(Error::Transport(MockError(9)))
    );
    r.usb().finish();
}

#[test]
fn a_backend_that_claims_more_than_wlength_is_refused() {
    let mut scratch = [0u8; 16];
    let mut r = list_reader(
        vec![Step::ControlInClaim(setup("A1 02 00 00 00 00 04 00"), 8)],
        1,
        0,
        0,
        &mut scratch,
    );
    let mut out = [0u32; 1];
    assert_eq!(
        r.clock_frequencies_khz(&mut out),
        Err(Error::TransportLength {
            reported: 8,
            capacity: 4
        })
    );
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

// ---- SetParameters refused, T0APDU, SetDataRateAndClockFrequency ---------------------------

#[test]
fn a_set_parameters_without_a_structure_in_the_failure_stays_command_failed() {
    // constructed from CCID 1.1 §6.2.3: "Command Not Supported" is bStatus 01xx0000 (40h here),
    // bError 00h, dwLength 0 and no structure
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("61 07 00 00 00 00 00 01 00 00 11 10 00 45 00 20 00")),
            Step::In(h("82 00 00 00 00 00 00 40 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.set_parameters(t1_structure()),
        Err(Error::CommandFailed {
            status: SlotStatus(0x40),
            error: SlotError(0x00),
            kind: ErrorKind::CommandNotSupported,
        })
    );
    r.usb().finish();
}

#[test]
fn only_set_parameters_surfaces_the_settings_of_a_failure() {
    // constructed: a failed GetParameters that nevertheless carries a structure is still the
    // plain failure; CCID 1.1 §6.2.3 gives the unchanged settings to a refused SetParameters only
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6C 00 00 00 00 00 00 00 00 00")),
            Step::In(h("82 07 00 00 00 00 00 40 0F 01 11 10 00 45 00 20 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.get_parameters(),
        Err(Error::CommandFailed {
            error: SlotError(0x0F),
            ..
        })
    ));
    r.usb().finish();
}

#[test]
fn t0_apdu_sends_the_change_bits_and_class_bytes_and_reports_the_slot_status() {
    // constructed from CCID 1.1 §6.1.10: 6Ah, dwLength 0, bmChanges 03h (both fields significant)
    // at offset 7, bClassGetResponse FFh (echo the APDU's class) at 8, bClassEnvelope 80h at 9;
    // the answer is a SlotStatus (§6.2.2) with the clock stopped (bClockStatus 01h)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6A 00 00 00 00 00 00 03 FF 80")),
            Step::In(h("81 00 00 00 00 00 00 00 00 01")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.t0_apdu(T0ApduChanges(0x03), 0xFF, 0x80),
        Ok(SlotReport {
            icc_status: IccStatus::PresentActive,
            clock_status: ClockStatus::StoppedLow,
        })
    );
    r.usb().finish();
}

#[test]
fn t0_apdu_on_a_reader_without_it_is_command_not_supported() {
    // constructed from CCID 1.1 §6.1.10 (error table: bmICCStatus 0, bmCommandStatus 1, bError 0)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("6A 00 00 00 00 00 00 01 00 00")),
            Step::In(h("81 00 00 00 00 00 00 40 00 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.t0_apdu(T0ApduChanges(0x01), 0x00, 0x00),
        Err(Error::CommandFailed {
            error: SlotError(0x00),
            ..
        })
    ));
    r.usb().finish();
}

#[test]
fn set_data_rate_sends_both_values_and_returns_what_the_reader_uses() {
    // constructed from CCID 1.1 §6.1.14 and §6.2.5: 73h, dwLength 8, three RFU bytes, then
    // dwClockFrequency 3000 kHz (0BB8h) at offset 10 and dwDataRate 9600 bps (2580h) at 14, both
    // little endian; the answer 84h reports 4000 kHz (0FA0h) and 10752 bps (2A00h)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("73 08 00 00 00 00 00 00 00 00 B8 0B 00 00 80 25 00 00")),
            Step::In(h("84 08 00 00 00 00 00 00 00 00 A0 0F 00 00 00 2A 00 00")),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.set_data_rate_and_clock_frequency(3000, 9600),
        Ok(DataRateAndClock {
            clock_khz: 4000,
            data_rate_bps: 10752,
        })
    );
    r.usb().finish();
}

#[test]
fn set_data_rate_on_a_reader_without_it_is_command_not_supported() {
    // constructed from CCID 1.1 §6.1.14 (error table: bmICCStatus 0, bmCommandStatus 1, bError 0)
    // and §6.2.5 (dwLength is 8 in every answer of this type, here with zero rates)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("73 08 00 00 00 00 00 00 00 00 B8 0B 00 00 80 25 00 00")),
            Step::In(h("84 08 00 00 00 00 00 40 00 00 00 00 00 00 00 00 00 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.set_data_rate_and_clock_frequency(3000, 9600),
        Err(Error::CommandFailed {
            error: SlotError(0x00),
            ..
        })
    ));
    r.usb().finish();
}

// ---- slot tracking over the Interrupt-IN pipe ----------------------------------------------

/// constructed: a reader with `bMaxSlotIndex` `max` (the blob's class descriptor, one byte
/// changed).
fn slots_reader(max: u8, steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    let cfg = blob_with_class(&class_with(OFF_MAX_SLOT_INDEX, &[max]));
    Reader::from_configuration(Script::new(steps), &cfg, scratch).unwrap()
}

fn changes(e: Option<SlotEvent>) -> Vec<(u8, bool)> {
    match e {
        Some(SlotEvent::SlotChange(c)) => c.iter().collect(),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn every_slot_starts_empty_and_a_notification_sets_each_to_its_reported_state() {
    // constructed from CCID 1.1 §6.3.1: a 4 slot reader, one byte; 07h is slot 0 present and
    // changed (bits 1..0 = 11b), slot 1 present and unchanged (bits 3..2 = 01b); then 0Ah is slot 0
    // absent and changed (10b) and slot 1 absent and changed (10b)
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        3,
        vec![
            Step::Interrupt(Some(h("50 07"))),
            Step::Interrupt(Some(h("50 0A"))),
        ],
        &mut scratch,
    );
    assert_eq!(r.slot_states().slot_count(), 4);
    assert!(!r.slot_states().present(0) && !r.slot_states().present(1));
    assert_eq!(changes(r.poll_slots().unwrap()), vec![(0, true)]);
    assert!(r.slot_states().present(0));
    assert!(
        r.slot_states().present(1),
        "unchanged slots take the reported state too"
    );
    assert!(!r.slot_states().present(2) && !r.slot_states().present(3));
    assert_eq!(
        changes(r.poll_slots().unwrap()),
        vec![(0, false), (1, false)]
    );
    assert!(!r.slot_states().present(0) && !r.slot_states().present(1));
    r.usb().finish();
}

#[test]
fn a_card_replaced_between_messages_is_a_change_although_the_state_is_the_same() {
    // constructed from CCID 1.1 §6.3.1 ("more than one change can occur between deliveries"): slot
    // 0 is present, then a message says present and changed (03h)
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        0,
        vec![
            Step::Interrupt(Some(h("50 03"))),
            Step::Interrupt(Some(h("50 03"))),
            Step::Interrupt(Some(h("50 01"))),
        ],
        &mut scratch,
    );
    assert_eq!(changes(r.poll_slots().unwrap()), vec![(0, true)]);
    assert_eq!(changes(r.poll_slots().unwrap()), vec![(0, true)]);
    assert_eq!(
        changes(r.poll_slots().unwrap()),
        Vec::new(),
        "present, unchanged"
    );
    assert!(r.slot_states().present(0));
    r.usb().finish();
}

#[test]
fn slots_beyond_the_first_byte_are_tracked_and_slots_the_reader_lacks_are_ignored() {
    // constructed from CCID 1.1 §6.3.1: a 5 slot reader reports two bytes, slot 4 in byte 1
    // bits 1..0; 03h there is slot 4 present and changed. A 1 slot reader given the same bytes
    // has no slot 4 and ignores it
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(4, vec![Step::Interrupt(Some(h("50 00 03")))], &mut scratch);
    assert_eq!(changes(r.poll_slots().unwrap()), vec![(4, true)]);
    assert!(r.slot_states().present(4) && !r.slot_states().present(0));
    r.usb().finish();

    let mut scratch = [0u8; 300];
    let mut r = slots_reader(0, vec![Step::Interrupt(Some(h("50 00 03")))], &mut scratch);
    assert_eq!(changes(r.poll_slots().unwrap()), Vec::new());
    assert!(!r.slot_states().present(4));
    r.usb().finish();
}

#[test]
fn a_notification_shorter_than_the_slot_count_needs_is_refused_and_changes_nothing() {
    // constructed from CCID 1.1 §6.3.1: bmSlotICCState is "2 bits * number of slots rounded up
    // to the nearest byte", so a 5 slot reader sends two bytes. Slot 4 is present; then one
    // state byte arrives (slots 0 to 3 only). Reading the missing byte as "empty" would forget
    // the card in slot 4, so the message is refused instead
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        4,
        vec![
            Step::Interrupt(Some(h("50 00 01"))),
            Step::Interrupt(Some(h("50 01"))),
        ],
        &mut scratch,
    );
    r.poll_slots().unwrap();
    assert!(r.slot_states().present(4));
    assert!(matches!(
        r.poll_slots(),
        Err(Error::Frame(ccid_usb::proto::Error::Truncated {
            needed: 3,
            have: 2
        }))
    ));
    assert!(
        r.slot_states().present(4),
        "the card in slot 4 is still there"
    );
    assert!(!r.slot_states().present(0));
    r.usb().finish();
}

#[test]
fn a_timeout_changes_nothing_and_a_message_that_does_not_parse_changes_nothing() {
    // constructed: slot 0 present, then no event, then a NotifySlotChange cut off before its
    // state byte (CCID 1.1 §6.3.1 has one at least)
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        0,
        vec![
            Step::Interrupt(Some(h("50 03"))),
            Step::Interrupt(None),
            Step::Interrupt(Some(h("50"))),
        ],
        &mut scratch,
    );
    r.poll_slots().unwrap();
    assert_eq!(r.poll_slots(), Ok(None));
    assert!(matches!(r.poll_slots(), Err(Error::Frame(_))));
    assert!(r.slot_states().present(0));
    r.usb().finish();
}

#[test]
fn an_overcurrent_error_marks_the_slot_until_its_card_changes() {
    // constructed from CCID 1.1 §6.3.2: 51h, bSlot 01h, bSeq 07h, bHardwareErrorCode 01h
    // (overcurrent). Then slot 0's state without a change (01h) keeps the mark, and a change
    // (02h, removed) clears it
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        1,
        vec![
            Step::Interrupt(Some(h("51 01 07 01"))),
            Step::Interrupt(Some(h("50 04"))),
            Step::Interrupt(Some(h("50 08"))),
        ],
        &mut scratch,
    );
    assert_eq!(
        r.poll_slots(),
        Ok(Some(SlotEvent::HardwareError {
            slot: 1,
            seq: 7,
            code: ccid_usb::proto::HardwareErrorCode(0x01),
        }))
    );
    assert!(r.slot_states().overcurrent(1) && !r.slot_states().overcurrent(0));
    r.poll_slots().unwrap(); // slot 1 present, unchanged
    assert!(r.slot_states().overcurrent(1));
    r.poll_slots().unwrap(); // slot 1 absent, changed
    assert!(!r.slot_states().overcurrent(1));
    r.usb().finish();
}

#[test]
fn a_hardware_error_without_the_overcurrent_bit_is_reported_but_marks_nothing() {
    // constructed from CCID 1.1 §6.3.2: bHardwareErrorCode is a bitwise OR, 01h is overcurrent
    // and the other bits are "to be defined"; 02h is such a bit
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        0,
        vec![Step::Interrupt(Some(h("51 00 00 02")))],
        &mut scratch,
    );
    assert!(matches!(
        r.poll_slots(),
        Ok(Some(SlotEvent::HardwareError {
            slot: 0,
            seq: 0,
            ..
        }))
    ));
    assert!(!r.slot_states().overcurrent(0));
    r.usb().finish();
}

#[test]
fn powering_the_slot_on_again_clears_its_overcurrent_mark() {
    // constructed: overcurrent on slot 0, then IccPowerOn (62h) and an ATR; the mark is this
    // crate's reading of CCID 1.1 §6.3.2 (the reader deactivated the slot)
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        0,
        vec![
            Step::Interrupt(Some(h("51 00 00 01"))),
            Step::Out(h("62 00 00 00 00 00 00 00 00 00")),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 3B 00")),
        ],
        &mut scratch,
    );
    r.poll_slots().unwrap();
    assert!(r.slot_states().overcurrent(0));
    let mut atr = [0u8; 33];
    r.power_on(PowerSelect::Automatic, &mut atr).unwrap();
    assert!(!r.slot_states().overcurrent(0));
    r.usb().finish();
}

#[test]
fn a_failed_power_on_keeps_the_overcurrent_mark() {
    // constructed: the same, but the reader refuses the power on (bmCommandStatus 1, ICC_MUTE)
    let mut scratch = [0u8; 300];
    let mut r = slots_reader(
        0,
        vec![
            Step::Interrupt(Some(h("51 00 00 01"))),
            Step::Out(h("62 00 00 00 00 00 00 00 00 00")),
            Step::In(h("80 00 00 00 00 00 00 41 FE 00")),
        ],
        &mut scratch,
    );
    r.poll_slots().unwrap();
    let mut atr = [0u8; 33];
    assert!(r.power_on(PowerSelect::Automatic, &mut atr).is_err());
    assert!(r.slot_states().overcurrent(0));
    r.usb().finish();
}
