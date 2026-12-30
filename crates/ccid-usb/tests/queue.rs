//! Commands in flight on several slots at once: `Reader::submit` and `Reader::poll_response`
//! (CCID 1.1 §3.1.3: "The Host can send up to bMaxCCIDBusySlots number of commands to the CCID if
//! all of these commands are dedicated to different idle slots. It is the responsibility of the
//! Host to keep track of all busy slots"). Every message is `constructed`: CCID 1.1 has no hex
//! dump of a multi-slot exchange. The scripted pipe fails the test if a Bulk-OUT message is sent
//! that the script does not expect, so "refused unsent" is checked by the script ending.

mod common;

use ccid_usb::{Completed, Error, Reader, ReaderInfo};
use common::{
    OFF_MAX_SLOT_INDEX, Script, Step, blob_features_max, blob_with_class, class_with, data_block,
    h, xfr,
};

/// Offset of `bMaxCCIDBusySlots` in the class descriptor (CCID 1.1 §5.1, offset 53).
const OFF_MAX_BUSY: usize = 53;

/// A short APDU reader with `slots` slots (`bMaxSlotIndex` + 1) that takes `busy` commands at once.
fn reader(steps: Vec<Step>, slots: u8, busy: u8, scratch: &mut [u8]) -> Reader<'_, Script> {
    let mut class = class_with(OFF_MAX_SLOT_INDEX, &[slots - 1]);
    class[OFF_MAX_BUSY] = busy;
    Reader::from_configuration(Script::new(steps), &blob_with_class(&class), scratch).unwrap()
}

const SELECT: [u8; 5] = [0x00, 0xA4, 0x04, 0x00, 0x00];

#[test]
fn commands_to_two_slots_are_both_sent_before_either_is_answered_and_answers_may_cross() {
    // constructed: slot 0 gets bSeq 0, slot 1 gets bSeq 1, both Bulk-OUT messages go out before any
    // Bulk-IN is read; the reader answers slot 1 first
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(1, 1, 0x00, 0, 0, &[0xB1, 0x90, 0x00])),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0xB0, 0x90, 0x00])),
        ],
        2,
        2,
        &mut scratch,
    );
    assert_eq!(r.submit(0, &SELECT), Ok(0));
    assert_eq!(r.submit(1, &SELECT), Ok(1));
    assert_eq!(r.busy_slots(), 2);
    assert!(r.is_busy(0) && r.is_busy(1));
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 1, len: 3 }));
    assert_eq!(&out[..3], &[0xB1, 0x90, 0x00]);
    assert!(r.is_busy(0) && !r.is_busy(1));
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 0, len: 3 }));
    assert_eq!(&out[..3], &[0xB0, 0x90, 0x00]);
    assert_eq!(r.busy_slots(), 0);
    // literal header of the second message: 6Fh, dwLength 5, slot 1, seq 1, bBWI 0, level 0000h
    assert_eq!(r.usb().sent[1][..10], h("6F 05 00 00 00 01 01 00 00 00"));
    r.usb().finish();
}

#[test]
fn a_command_beyond_bmaxccidbusyslots_is_not_sent_until_one_is_answered() {
    // constructed: 3 slots, bMaxCCIDBusySlots 2
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x90, 0x00])),
            Step::Out(xfr(2, 2, 0, &SELECT)),
        ],
        3,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    r.submit(1, &SELECT).unwrap();
    assert_eq!(
        r.submit(2, &SELECT),
        Err(Error::TooManyBusySlots { max: 2 })
    );
    assert_eq!(r.next_seq(), 2, "a refused command takes no bSeq");
    let mut out = [0u8; 8];
    r.poll_response(&mut out).unwrap();
    assert_eq!(r.submit(2, &SELECT), Ok(2));
    r.usb().finish();
}

#[test]
fn a_reader_that_queues_nothing_takes_one_command_at_a_time() {
    // constructed: bMaxCCIDBusySlots 01h with two slots
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![Step::Out(xfr(0, 0, 0, &SELECT))], 2, 1, &mut scratch);
    r.submit(0, &SELECT).unwrap();
    assert_eq!(
        r.submit(1, &SELECT),
        Err(Error::TooManyBusySlots { max: 1 })
    );
    r.usb().finish();
}

#[test]
fn a_descriptor_that_says_zero_busy_slots_is_read_as_one() {
    // constructed: bMaxCCIDBusySlots 00h is outside 01h-FFh (CCID 1.1 §5.1); the lenient parse
    // accepts the descriptor and one command still goes out
    let mut class = class_with(OFF_MAX_SLOT_INDEX, &[1]);
    class[OFF_MAX_BUSY] = 0;
    let info = ReaderInfo::from_configuration_lenient(&blob_with_class(&class)).unwrap();
    let mut scratch = [0u8; 300];
    let mut r = Reader::new(
        Script::new(vec![Step::Out(xfr(0, 0, 0, &SELECT))]),
        info,
        &mut scratch,
    );
    assert_eq!(r.submit(0, &SELECT), Ok(0));
    assert_eq!(
        r.submit(1, &SELECT),
        Err(Error::TooManyBusySlots { max: 1 })
    );
    r.usb().finish();
}

#[test]
fn a_slot_takes_one_command_at_a_time() {
    // constructed: the second command to slot 0 is refused although a busy slot is free
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![Step::Out(xfr(0, 0, 0, &SELECT))], 2, 2, &mut scratch);
    r.submit(0, &SELECT).unwrap();
    assert_eq!(r.submit(0, &SELECT), Err(Error::SlotBusy { slot: 0 }));
    r.usb().finish();
}

#[test]
fn a_slot_above_the_highest_and_a_command_larger_than_one_message_are_refused_unsent() {
    // constructed: bMaxSlotIndex 1; dwMaxCCIDMessageLength 271 leaves 261 data bytes; a queued
    // command is never chained
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![], 2, 2, &mut scratch);
    assert_eq!(
        r.submit(2, &SELECT),
        Err(Error::SlotOutOfRange {
            slot: 2,
            max_slot_index: 1
        })
    );
    assert_eq!(
        r.submit(0, &[0u8; 262]),
        Err(Error::CommandTooLarge {
            needed: 262,
            max: 261
        })
    );
    // the scratch buffer limits it too: 100 bytes leave 90
    let mut small = [0u8; 100];
    let mut r2 = reader(vec![], 2, 2, &mut small);
    assert_eq!(
        r2.submit(0, &[0u8; 91]),
        Err(Error::CommandTooLarge {
            needed: 91,
            max: 90
        })
    );
    assert_eq!(r.busy_slots() + r2.busy_slots(), 0);
}

#[test]
fn a_time_extension_for_one_slot_leaves_the_other_waiting() {
    // constructed from §6.2.6: slot 0 asks for more time (bStatus 80h, bError 01h) before slot 1
    // answers, then slot 0 answers
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
            Step::In(data_block(1, 1, 0x00, 0, 0, &[0x90, 0x00])),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x6A, 0x82])),
        ],
        2,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    r.submit(1, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 1, len: 2 }));
    assert!(r.is_busy(0), "a time extension is not an answer");
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 0, len: 2 }));
    assert_eq!(&out[..2], &[0x6A, 0x82]);
    r.usb().finish();
}

#[test]
fn each_slot_counts_its_own_time_extensions() {
    // constructed: the bound is one extension per command. Slot 0 and slot 1 each ask once, which is
    // within the bound for each; a shared count would make the second one the second extension.
    // Then slot 0 asks again and is over its own bound, and stays busy (it must be aborted).
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
            Step::In(data_block(1, 1, 0x80, 0x01, 0, &[])),
            Step::In(data_block(1, 1, 0x00, 0, 0, &[0x90, 0x00])),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
        ],
        2,
        2,
        &mut scratch,
    );
    r.set_max_time_extensions(1);
    r.submit(0, &SELECT).unwrap();
    r.submit(1, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 1, len: 2 }));
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::TimeExtensionLimit { limit: 1 })
    );
    assert!(r.is_busy(0));
    r.usb().finish();
}

#[test]
fn the_extension_count_starts_again_with_each_command_on_a_slot() {
    // constructed: the bound is one extension per command; the same slot is used twice and each
    // command is extended once
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x80, 0x01, 0, &[])),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x90, 0x00])),
            Step::Out(xfr(0, 1, 0, &SELECT)),
            Step::In(data_block(0, 1, 0x80, 0x01, 0, &[])),
            Step::In(data_block(0, 1, 0x00, 0, 0, &[0x90, 0x00])),
        ],
        1,
        1,
        &mut scratch,
    );
    r.set_max_time_extensions(1);
    let mut out = [0u8; 8];
    for _ in 0..2 {
        r.submit(0, &SELECT).unwrap();
        assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 0, len: 2 }));
    }
    r.usb().finish();
}

#[test]
fn a_failed_command_makes_its_slot_idle_and_leaves_the_other_busy() {
    // constructed: slot 0 fails with ICC_MUTE (FEh, bStatus 41h); it can take a new command, slot 1
    // is still waiting
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x41, 0xFE, 0, &[])),
            Step::Out(xfr(0, 2, 0, &SELECT)),
        ],
        2,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    r.submit(1, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert!(matches!(
        r.poll_response(&mut out),
        Err(Error::CommandFailed { .. })
    ));
    assert!(!r.is_busy(0) && r.is_busy(1));
    assert_eq!(r.submit(0, &SELECT), Ok(2));
    r.usb().finish();
}

#[test]
fn a_reserved_status_also_ends_the_command() {
    // constructed: bmCommandStatus 3 (bStatus C0h) is RFU (§6.2.6); the slot is idle afterwards
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(0, 0, 0xC0, 0, 0, &[])),
        ],
        1,
        1,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert!(matches!(
        r.poll_response(&mut out),
        Err(Error::ReservedCommandStatus(_))
    ));
    assert_eq!(r.busy_slots(), 0);
}

#[test]
fn an_answer_for_an_idle_slot_or_with_the_wrong_seq_or_type_is_refused() {
    // constructed: slot 0 in flight with seq 0. An answer for slot 1 (idle), then seq 5 for slot 0,
    // then a SlotStatus (81h) for slot 0; slot 0 stays busy through all three
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(1, 0, 0x00, 0, 0, &[])),
            Step::In(data_block(0, 5, 0x00, 0, 0, &[])),
            Step::In(h("81 00 00 00 00 00 00 00 00 00")),
        ],
        2,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::NotPending { slot: 1 })
    );
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::SeqMismatch {
            expected: 0,
            got: 5
        })
    );
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::UnexpectedMessage {
            expected: 0x80,
            got: 0x81
        })
    );
    assert!(r.is_busy(0));
    r.usb().finish();
}

#[test]
fn polling_with_nothing_in_flight_reads_nothing() {
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![], 1, 1, &mut scratch);
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Err(Error::NothingPending));
}

#[test]
fn a_response_that_does_not_fit_frees_the_slot_and_reports_the_size() {
    // constructed: the answer was read from the pipe, so the command is over even though the
    // caller's buffer was too small
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[1, 2, 3, 4, 5])),
        ],
        1,
        1,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 4];
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::ResponseTooLarge {
            needed: 5,
            capacity: 4
        })
    );
    assert_eq!(r.busy_slots(), 0);
}

#[test]
fn a_command_that_waits_for_its_own_answer_is_refused_while_one_is_queued() {
    // constructed: with slot 0 in flight the next Bulk-IN message could be its answer, so
    // GetSlotStatus and Transmit::transmit send nothing
    use apdu_exchange::Transmit;
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![Step::Out(xfr(0, 0, 0, &SELECT))], 2, 2, &mut scratch);
    r.submit(0, &SELECT).unwrap();
    assert_eq!(r.slot_status(), Err(Error::CommandsPending { count: 1 }));
    let mut resp = [0u8; 8];
    assert_eq!(
        r.transmit(&SELECT, &mut resp),
        Err(Error::CommandsPending { count: 1 })
    );
    assert_eq!(r.next_seq(), 1);
    r.usb().finish();
}

#[test]
fn bseq_is_one_counter_for_the_queue_and_the_synchronous_commands() {
    // constructed: two queued commands take 0 and 1, the next synchronous command takes 2
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[])),
            Step::In(data_block(1, 1, 0x00, 0, 0, &[])),
            Step::Out(h("65 00 00 00 00 00 02 00 00 00")),
            Step::In(h("81 00 00 00 00 00 02 00 00 00")),
        ],
        2,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    r.submit(1, &SELECT).unwrap();
    let mut out = [0u8; 8];
    r.poll_response(&mut out).unwrap();
    r.poll_response(&mut out).unwrap();
    r.slot_status().unwrap();
    r.usb().finish();
}

#[test]
fn a_queued_response_in_several_blocks_is_refused_at_extended_level_and_the_slot_stays_busy() {
    // constructed: bChainParameter 01h (the response begins and continues, §6.2.1) needs the
    // empty XfrBlock 0010h, which the queue does not send
    let cfg = blob_features_max(0x0004_00BE, 271);
    let mut scratch = [0u8; 300];
    let mut r = Reader::from_configuration(
        Script::new(vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, &[1, 2])),
        ]),
        &cfg,
        &mut scratch,
    )
    .unwrap();
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::UnexpectedChain { chain: 1 })
    );
    assert!(r.is_busy(0));
    r.usb().finish();
}

#[test]
fn below_extended_level_bchainparameter_is_ignored_on_the_queue_too() {
    // constructed: bChainParameter is RFU below extended level (§6.2.1)
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(data_block(0, 0, 0x00, 0, 0x01, &[1, 2])),
        ],
        1,
        1,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 0, len: 2 }));
}

#[test]
fn a_cut_short_message_on_the_queue_is_an_interrupted_response_and_the_slot_stays_busy() {
    // constructed from §6.2.7: a header that announces 4 data bytes and brings 1; which command
    // it was cannot be told reliably, so nothing is freed
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::In(h("80 04 00 00 00 00 00 00 00 00 AA")),
        ],
        1,
        1,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(
        r.poll_response(&mut out),
        Err(Error::Interrupted {
            needed: 14,
            have: 11
        })
    );
    assert!(r.is_busy(0));
}

// ---- Abort with commands queued -----------------------------------------------------------

#[test]
fn an_acknowledged_abort_makes_its_slot_idle_again() {
    // constructed from §5.3.1 and §6.1.13: slot 0 holds seq 0; the abort takes seq 1 and its
    // SlotStatus ends it; the aborted command's late answer (CMD_ABORTED) is discarded
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(xfr(0, 0, 0, &SELECT)),
            Step::Control(h("21 01 00 01 00 00 00 00").try_into().unwrap()),
            Step::Out(h("72 00 00 00 00 00 01 00 00 00")),
            Step::In(data_block(0, 0, 0x41, 0xFF, 0, &[])),
            Step::In(h("81 00 00 00 00 00 01 00 00 00")),
            Step::Out(xfr(0, 2, 0, &SELECT)),
        ],
        2,
        2,
        &mut scratch,
    );
    r.submit(0, &SELECT).unwrap();
    r.abort().unwrap();
    assert_eq!(r.busy_slots(), 0);
    assert_eq!(r.submit(0, &SELECT), Ok(2));
    r.usb().finish();
}

#[test]
fn an_abort_is_refused_unsent_while_another_slot_has_a_queued_command() {
    // constructed: slot 1 is in flight; aborting slot 0 would discard answers up to the SlotStatus,
    // which could be slot 1's
    let mut scratch = [0u8; 300];
    let mut r = reader(vec![Step::Out(xfr(1, 0, 0, &SELECT))], 2, 2, &mut scratch);
    r.submit(1, &SELECT).unwrap();
    assert_eq!(r.slot(), 0);
    assert_eq!(r.abort(), Err(Error::CommandsPending { count: 1 }));
    assert_eq!(r.next_seq(), 1, "the refused abort takes no bSeq");
    r.usb().finish();
}

// ---- Secure on the queue -------------------------------------------------------------------

/// constructed: `abPINOperationDataStructure` for operation 02h (transfer PIN), one byte.
const TRANSFER_PIN: [u8; 1] = [0x02];

fn secure(slot: u8, seq: u8, data: &[u8]) -> Vec<u8> {
    common::encode_command(&ccid_usb::proto::Command {
        slot,
        seq,
        body: ccid_usb::proto::CommandBody::Secure {
            bwi: 0,
            level_parameter: 0,
            data,
        },
    })
}

#[test]
fn a_queued_pin_operation_is_a_secure_message_and_does_not_hold_up_another_slot() {
    // constructed: slot 0 starts a PIN operation (Secure, bSeq 0), slot 1 gets an XfrBlock (bSeq 1);
    // the reader answers slot 1 first, the user finishes the PIN entry later (CCID 1.1 §3.1.3,
    // §6.1.11). Both answers are DataBlocks (§6.1.11.10).
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(secure(0, 0, &TRANSFER_PIN)),
            Step::Out(xfr(1, 1, 0, &SELECT)),
            Step::In(data_block(1, 1, 0x00, 0, 0, &[0x90, 0x00])),
            Step::In(data_block(0, 0, 0x00, 0, 0, &[0x90, 0x00])),
        ],
        2,
        2,
        &mut scratch,
    );
    assert_eq!(r.submit_secure(0, &TRANSFER_PIN), Ok(0));
    assert_eq!(r.submit(1, &SELECT), Ok(1));
    let mut out = [0u8; 8];
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 1, len: 2 }));
    assert!(r.is_busy(0));
    assert_eq!(r.poll_response(&mut out), Ok(Completed { slot: 0, len: 2 }));
    // literal header: 69h, dwLength 1, slot 0, seq 0, bBWI 0, level 0000h, then bPINOperation
    assert_eq!(r.usb().sent[0], h("69 01 00 00 00 00 00 00 00 00 02"));
    r.usb().finish();
}

#[test]
fn a_queued_pin_operation_obeys_the_same_limits_as_a_queued_apdu() {
    // constructed: a slot above bMaxSlotIndex, a busy slot and a structure larger than one message
    // are refused unsent
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![Step::Out(secure(0, 0, &TRANSFER_PIN))],
        2,
        2,
        &mut scratch,
    );
    assert!(matches!(
        r.submit_secure(2, &TRANSFER_PIN),
        Err(Error::SlotOutOfRange { slot: 2, .. })
    ));
    r.submit_secure(0, &TRANSFER_PIN).unwrap();
    assert_eq!(
        r.submit_secure(0, &TRANSFER_PIN),
        Err(Error::SlotBusy { slot: 0 })
    );
    assert!(matches!(
        r.submit_secure(1, &[0u8; 300]),
        Err(Error::CommandTooLarge { .. })
    ));
    r.usb().finish();
}
