//! `PC_to_RDR_Secure` (CCID 1.1 §6.1.11) and `PC_to_RDR_Mechanical` (§6.1.12) against the scripted
//! pipe. Every byte string is `constructed`: the standard has no hex dump of either message. The
//! literal strings were assembled from the layout tables of §6.1.11, §6.1.11.1, §6.1.11.2 and
//! §6.1.12; the PIN structure is also built with the `proto` encoder and compared, so a wrong
//! offset shared by encoder and reader cannot hide. The values of the format fields are NOT
//! interpreted by this crate and are arbitrary here.

mod common;

use ccid_usb::proto::{
    Command, CommandBody, EntryValidation, ErrorKind, IccStatus, MechanicalFunction, PinBlock,
    PinFormat, PinLengthFormat, PinModify, PinOperation, PinVerify,
};
use ccid_usb::{Error, Reader};
use common::{
    OFF_MAX_SLOT_INDEX, Script, Step, blob, blob_features_max, blob_with_class, class_with,
    data_block, encode_command, h, slot_status,
};

fn short_reader(steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    Reader::from_configuration(Script::new(steps), &blob(), scratch).unwrap()
}

fn extended_reader(steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    let cfg = blob_features_max(0x0004_00BE, 271);
    Reader::from_configuration(Script::new(steps), &cfg, scratch).unwrap()
}

/// constructed: the `abData` of a PIN verification, 28 bytes: bPINOperation 00h, then the 14 fixed
/// bytes of §6.1.11.2 (bTimeOut 1Eh, bmFormatString 82h, bmPINBlockString 08h, bmPINLengthFormat
/// 00h, wPINMaxExtraDigit 08 04, bEntryValidationCondition 02h, bNumberMessage 01h, wLangId 0409h
/// little endian, bMsgIndex 00h, bTeoPrologue 00 00 00), then abPINApdu `00 20 00 80 08` and eight
/// `FF` bytes (a VERIFY, INS 20h, which §6.1.11.7 says is the only one a reader should take).
const VERIFY: &str =
    "00 1E 82 08 00 08 04 02 01 09 04 00 00 00 00 00 20 00 80 08 FF FF FF FF FF FF FF FF";

fn verify_via_the_encoder() -> Vec<u8> {
    let apdu = h("00 20 00 80 08 FF FF FF FF FF FF FF FF");
    let op = PinOperation::Verify(PinVerify {
        timeout_s: 0x1E,
        format: PinFormat(0x82),
        block: PinBlock(0x08),
        length_format: PinLengthFormat(0x00),
        pin_max_extra_digit: [0x08, 0x04],
        entry_validation: EntryValidation(0x02),
        number_message: 1,
        lang_id: 0x0409,
        msg_index: 0,
        teo_prologue: [0; 3],
        apdu: &apdu,
    });
    let mut buf = vec![0u8; op.encoded_len()];
    op.encode_into(&mut buf).unwrap();
    buf
}

fn secure_message(slot: u8, seq: u8, level: u16, data: &[u8]) -> Vec<u8> {
    encode_command(&Command {
        slot,
        seq,
        body: CommandBody::Secure {
            bwi: 0,
            level_parameter: level,
            data,
        },
    })
}

// ---- Secure --------------------------------------------------------------------------------

#[test]
fn a_pin_verification_is_one_secure_message_and_the_cards_answer_comes_back() {
    // constructed: Secure, slot 0, seq 0, dwLength 1Ch, bBWI 00h, wLevelParameter 0000h (short
    // APDU level: RFU), then the 28 byte structure. The DataBlock carries the card's 90 00.
    let data = h(VERIFY);
    assert_eq!(data, verify_via_the_encoder(), "literal and encoder agree");
    let wire = [h("69 1C 00 00 00 00 00 00 00 00"), data.clone()].concat();
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(wire.clone()),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 8];
    assert_eq!(r.secure(&data, &mut out), Ok(2));
    assert_eq!(&out[..2], &[0x90, 0x00]);
    assert_eq!(r.usb().sent[0], wire);
    assert_eq!(r.next_seq(), 1, "a Secure consumes a bSeq");
    r.usb().finish();
}

#[test]
fn secure_follows_the_slot_and_a_cancelled_entry_is_a_failure_with_its_code() {
    // constructed: bMaxSlotIndex 1, slot 1; the user cancels on the pad: bStatus 40h (ICC present
    // and active, failed), bError EFh = PIN_CANCELLED (CCID 1.1 §6.2.6, Table 6.2-2)
    let cfg = blob_with_class(&class_with(OFF_MAX_SLOT_INDEX, &[1]));
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out([h("69 1C 00 00 00 01 00 00 00 00"), h(VERIFY)].concat()),
            Step::In(data_block(1, 0, 0x40, 0xEF, 0, &[])),
        ]),
        &cfg,
        &mut scratch,
    )
    .unwrap();
    r.set_slot(1).unwrap();
    let mut out = [0u8; 8];
    match r.secure(&h(VERIFY), &mut out) {
        Err(Error::CommandFailed { error, kind, .. }) => {
            assert_eq!(error.0, 0xEF);
            assert_eq!(kind, ErrorKind::PinCancelled);
        }
        other => panic!("{other:?}"),
    }
    r.usb().finish();
}

#[test]
fn a_pin_entry_that_times_out_is_pin_timeout_and_a_reader_without_a_pad_says_not_supported() {
    // constructed: bError F0h = PIN_TIMEOUT, then bError 00h with bStatus 40h = "Command Not
    // Supported" (§6.1.11.10)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out([h("69 1C 00 00 00 00 00 00 00 00"), h(VERIFY)].concat()),
            Step::In(data_block(0, 0, 0x40, 0xF0, 0, &[])),
            Step::Out([h("69 1C 00 00 00 00 01 00 00 00"), h(VERIFY)].concat()),
            Step::In(data_block(0, 1, 0x40, 0x00, 0, &[])),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 8];
    assert!(matches!(
        r.secure(&h(VERIFY), &mut out),
        Err(Error::CommandFailed {
            kind: ErrorKind::PinTimeout,
            ..
        })
    ));
    assert!(matches!(
        r.secure(&h(VERIFY), &mut out),
        Err(Error::CommandFailed {
            kind: ErrorKind::CommandNotSupported,
            ..
        })
    ));
    r.usb().finish();
}

#[test]
fn the_wait_for_the_pin_is_a_run_of_time_extensions_and_each_is_followed() {
    // constructed from §6.2.6: two bmCommandStatus 2 messages (bStatus 80h, bError 01h) with the
    // same bSeq, then the answer. The bound of one extension refuses the second.
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out([h("69 1C 00 00 00 00 00 00 00 00"), h(VERIFY)].concat()),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
            Step::In(h("80 02 00 00 00 00 00 00 00 00 90 00")),
            Step::Out([h("69 1C 00 00 00 00 01 00 00 00"), h(VERIFY)].concat()),
            Step::In(data_block(0, 1, 0x80, 0x01, 0, &[])),
            Step::In(data_block(0, 1, 0x80, 0x01, 0, &[])),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 8];
    assert_eq!(r.secure(&h(VERIFY), &mut out), Ok(2));
    r.set_max_time_extensions(1);
    assert_eq!(
        r.secure(&h(VERIFY), &mut out),
        Err(Error::TimeExtensionLimit { limit: 1 })
    );
    r.usb().finish();
}

#[test]
fn a_structure_larger_than_one_message_is_refused_unsent_below_extended_level() {
    // constructed: short level, dwMaxCCIDMessageLength 271, so 261 bytes fit and 262 do not
    let mut scratch = [0u8; 300];
    let mut r = short_reader(vec![], &mut scratch);
    let mut out = [0u8; 8];
    assert_eq!(
        r.secure(&[0u8; 262], &mut out),
        Err(Error::CommandTooLarge {
            needed: 262,
            max: 261
        })
    );
    assert_eq!(r.next_seq(), 0);
    r.usb().finish();
}

#[test]
fn a_modification_structure_larger_than_one_message_is_chained_at_extended_level() {
    // constructed from §6.1.11: wLevelParameter 0001h begins and continues, 0002h continues and
    // ends; bPINOperation 01h and the 13 fixed bytes of §6.1.11.7 are the start of the stream, the
    // tail (the APDU, here 300 bytes of 5A) fills the rest. 1 + 13 + 300 = 314 = 261 + 53.
    let tail = vec![0x5A; 300];
    let op = PinOperation::Modify(PinModify {
        timeout_s: 0x1E,
        format: PinFormat(0x82),
        block: PinBlock(0x08),
        length_format: PinLengthFormat(0x00),
        insertion_offset_old: 0,
        insertion_offset_new: 8,
        pin_max_extra_digit: [0x08, 0x04],
        confirm: ccid_usb::proto::ConfirmPin(0x01),
        entry_validation: EntryValidation(0x02),
        number_message: 0,
        lang_id: 0x0409,
        tail: &tail,
    });
    let mut data = vec![0u8; op.encoded_len()];
    op.encode_into(&mut data).unwrap();
    assert_eq!(data.len(), 314);
    assert_eq!(data[0], 0x01);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(secure_message(0, 0, 0x0001, &data[..261])),
            Step::In(h("80 00 00 00 00 00 00 00 00 10")),
            Step::Out(secure_message(0, 1, 0x0002, &data[261..])),
            Step::In(h("80 02 00 00 00 00 01 00 00 00 90 00")),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 8];
    assert_eq!(r.secure(&data, &mut out), Ok(2));
    let sent = r.usb().sent.clone();
    // literal headers, independent of the encoder: 69h, dwLength 261 = 0105h and 53 = 35h
    assert_eq!(sent[0][..10], h("69 05 01 00 00 00 00 00 01 00"));
    assert_eq!(sent[1][..10], h("69 35 00 00 00 00 01 00 02 00"));
    r.usb().finish();
}

#[test]
fn a_secure_answer_in_several_blocks_is_joined_with_empty_secure_messages() {
    // constructed from §6.1.11 (wLevelParameter 0010h: "empty abData, continuation of APDU response
    // is expected in the next RDR_to_PC_DataBlock") and §6.2.1 (bChainParameter 01h, 02h)
    let data = h(VERIFY);
    let mut scratch = [0u8; 300];
    let mut r = extended_reader(
        vec![
            Step::Out(secure_message(0, 0, 0x0000, &data)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, &[1, 2, 3])),
            Step::Out(secure_message(0, 1, 0x0010, &[])),
            Step::In(data_block(0, 1, 0x00, 0, 0x02, &[4, 0x90, 0x00])),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 16];
    assert_eq!(r.secure(&data, &mut out), Ok(6));
    assert_eq!(&out[..6], &[1, 2, 3, 4, 0x90, 0x00]);
    assert_eq!(
        r.usb().sent[1],
        h("69 00 00 00 00 00 01 00 10 00"),
        "literal continuation"
    );
    r.usb().finish();
}

#[test]
fn a_secure_answered_by_a_slot_status_is_the_wrong_message() {
    // constructed: Table 6.1-1 says the response to Secure is a DataBlock (80h)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out([h("69 1C 00 00 00 00 00 00 00 00"), h(VERIFY)].concat()),
            Step::In(slot_status(0, 0, 0x00, 0, 0)),
        ],
        &mut scratch,
    );
    let mut out = [0u8; 8];
    assert_eq!(
        r.secure(&h(VERIFY), &mut out),
        Err(Error::UnexpectedMessage {
            expected: 0x80,
            got: 0x81
        })
    );
}

// ---- Mechanical ----------------------------------------------------------------------------

#[test]
fn lock_and_unlock_send_function_04h_and_05h_and_report_the_slot_status() {
    // constructed from §6.1.12: 71h, dwLength 0, slot, seq, bFunction, abRFU 00 00; the answer is a
    // SlotStatus (bStatus 00h, bClockStatus 00h)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("71 00 00 00 00 00 00 04 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
            Step::Out(h("71 00 00 00 00 00 01 05 00 00")),
            Step::In(h("81 00 00 00 00 00 01 01 00 00")),
        ],
        &mut scratch,
    );
    let locked = r.mechanical(MechanicalFunction::LockCard).unwrap();
    assert_eq!(locked.icc_status, IccStatus::PresentActive);
    let unlocked = r.mechanical(MechanicalFunction::UnlockCard).unwrap();
    assert_eq!(unlocked.icc_status, IccStatus::PresentInactive);
    r.usb().finish();
}

#[test]
fn the_three_functions_the_standard_names_for_completeness_are_01h_02h_03h() {
    // constructed from §6.1.12 (values 01-03h "are included for completeness")
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("71 00 00 00 00 00 00 01 00 00")),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
            Step::Out(h("71 00 00 00 00 00 01 02 00 00")),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
            Step::Out(h("71 00 00 00 00 00 02 03 00 00")),
            Step::In(h("81 00 00 00 00 00 02 00 00 00")),
        ],
        &mut scratch,
    );
    r.mechanical(MechanicalFunction::AcceptCard).unwrap();
    r.mechanical(MechanicalFunction::EjectCard).unwrap();
    r.mechanical(MechanicalFunction::CaptureCard).unwrap();
    r.usb().finish();
}

#[test]
fn a_reader_without_a_motor_answers_command_not_supported_and_a_busy_slot_is_reported() {
    // constructed from the §6.1.12 error table: bStatus 40h with bError 00h, then bStatus 40h with
    // bError E0h (CMD_SLOT_BUSY)
    let mut scratch = [0u8; 300];
    let mut r = short_reader(
        vec![
            Step::Out(h("71 00 00 00 00 00 00 04 00 00")),
            Step::In(h("81 00 00 00 00 00 00 40 00 00")),
            Step::Out(h("71 00 00 00 00 00 01 04 00 00")),
            Step::In(h("81 00 00 00 00 00 01 40 E0 00")),
        ],
        &mut scratch,
    );
    assert!(matches!(
        r.mechanical(MechanicalFunction::LockCard),
        Err(Error::CommandFailed {
            kind: ErrorKind::CommandNotSupported,
            ..
        })
    ));
    assert!(matches!(
        r.mechanical(MechanicalFunction::LockCard),
        Err(Error::CommandFailed {
            kind: ErrorKind::CmdSlotBusy,
            ..
        })
    ));
    r.usb().finish();
}
