//! `T1Reader::secure`: PIN entry on a TPDU level T=1 reader (CCID 1.1 §6.1.11).
//!
//! Every byte string is `constructed`. The structures follow CCID 1.1 §6.1.11.2 and §6.1.11.7,
//! the T=1 blocks ISO/IEC 7816-3:2006 §11.3 with the LRC computed here.

mod common;

use apdu_core::t1::Params;
use apdu_exchange::Transmit;
use ccid_usb::proto::{
    Command, CommandBody, ConfirmPin, EntryValidation, ErrorKind, PinBlock, PinFormat,
    PinLengthFormat, PinModify, PinOperation, PinVerify,
};
use ccid_usb::{Error, Reader, ReaderInfo, T1Reader};
use common::{MockError, Script, Step, blob_features_max, data_block, encode_command, h, xfr};

/// VERIFY with an eight byte template for the PIN: 13 bytes.
const VERIFY: &str = "00 20 00 80 08 FF FF FF FF FF FF FF FF";
/// The fields of the verification structure before `bTeoPrologue`.
const FIELDS: &str = "00 1E 8A 47 04 08 04 02 01 09 04 00";

fn info(max_message: u32) -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(0x0001_00BE, max_message)).unwrap()
}

fn block(pcb: u8, inf: &[u8]) -> Vec<u8> {
    let mut b = vec![0x00, pcb, u8::try_from(inf.len()).unwrap()];
    b.extend_from_slice(inf);
    b.push(b.iter().fold(0, |a, x| a ^ x));
    b
}

fn out(seq: u8, tpdu: &[u8]) -> Step {
    Step::Out(xfr(0, seq, 0, tpdu))
}

fn secure_out(seq: u8, data: &[u8]) -> Step {
    Step::Out(encode_command(&Command {
        slot: 0,
        seq,
        body: CommandBody::Secure {
            bwi: 0,
            level_parameter: 0,
            data,
        },
    }))
}

fn card(seq: u8, tpdu: &[u8]) -> Step {
    Step::In(data_block(0, seq, 0x00, 0x00, 0x00, tpdu))
}

/// S(IFS request) `FEh` and its response.
fn ifs() -> [Step; 2] {
    [
        out(0, &block(0xC1, &[0xFE])),
        card(0, &block(0xE1, &[0xFE])),
    ]
}

fn verify(apdu: &[u8]) -> PinOperation<'_> {
    PinOperation::Verify(PinVerify {
        timeout_s: 0x1E,
        format: PinFormat(0x8A),
        block: PinBlock(0x47),
        length_format: PinLengthFormat(0x04),
        pin_max_extra_digit: [0x08, 0x04],
        entry_validation: EntryValidation(0x02),
        number_message: 0x01,
        lang_id: 0x0409,
        msg_index: 0x00,
        // replaced by the session's prologue
        teo_prologue: [0xAA, 0xBB, 0xCC],
        apdu,
    })
}

/// `abData` of the verification `Secure`: the fields, the prologue, the APDU.
fn structure(teo: &str, apdu: &str) -> Vec<u8> {
    h(&format!("{FIELDS} {teo} {apdu}"))
}

fn run<R>(steps: Vec<Step>, params: Params, f: impl FnOnce(&mut T1Reader<'_, Script>) -> R) -> R {
    let mut scratch = [0u8; 271];
    let reader = Reader::new(Script::new(steps), info(271), &mut scratch);
    let mut t1 = T1Reader::new(reader, params).unwrap();
    let r = f(&mut t1);
    t1.into_reader().into_usb().finish();
    r
}

fn pin(
    t1: &mut T1Reader<'_, Script>,
    operation: &PinOperation<'_>,
) -> Result<Vec<u8>, Error<MockError>> {
    let mut response = [0u8; 64];
    let n = t1.secure(operation, &mut response)?;
    Ok(response[..n].to_vec())
}

#[test]
fn a_verification_is_a_secure_message_with_this_sessions_prologue() {
    let apdu = h(VERIFY);
    let [a, b] = ifs();
    let next = h("00 B0 00 00 00");
    run(
        vec![
            a,
            b,
            secure_out(1, &structure("00 00 0D", VERIFY)),
            card(1, &block(0x00, &[0x90, 0x00])),
            // the reader's I-block used N(S) 0, so the next one is 1
            out(2, &block(0x40, &next)),
            card(2, &block(0x40, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(pin(t1, &verify(&apdu)), Ok(vec![0x90, 0x00]));
            let mut response = [0u8; 8];
            assert_eq!(t1.transmit(&next, &mut response), Ok(2));
        },
    );
}

#[test]
fn a_modification_gets_the_prologue_after_its_message_indices() {
    let apdu = h("00 24 00 80 02 FF FF");
    // two bMsgIndex bytes, the prologue, the APDU
    let mut tail = h("00 01 AA BB CC");
    tail.extend_from_slice(&apdu);
    let operation = PinOperation::Modify(PinModify {
        timeout_s: 0,
        format: PinFormat(0x82),
        block: PinBlock(0x01),
        length_format: PinLengthFormat(0),
        insertion_offset_old: 0,
        insertion_offset_new: 1,
        pin_max_extra_digit: [0x08, 0x04],
        confirm: ConfirmPin(0x01),
        entry_validation: EntryValidation(0x02),
        number_message: 2,
        lang_id: 0x0409,
        tail: &tail,
    });
    let data = h("01 00 82 01 00 00 01 08 04 01 02 02 09 04 00 01 00 00 07 00 24 00 80 02 FF FF");
    let [a, b] = ifs();
    run(
        vec![
            a,
            b,
            secure_out(1, &data),
            card(1, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| assert_eq!(pin(t1, &operation), Ok(vec![0x90, 0x00])),
    );
}

/// IFSC 8, so the 13 byte APDU is two I-blocks.
fn small_ifsc() -> Params {
    Params {
        ifsc: 8,
        ..Params::DEFAULT
    }
}

#[test]
fn an_apdu_longer_than_ifsc_goes_on_with_06h_and_the_next_prologue() {
    let apdu = h(VERIFY);
    let [a, b] = ifs();
    run(
        vec![
            a,
            b,
            // LEN 8 and the more bit; the reader still holds the whole APDU
            secure_out(1, &structure("00 20 08", VERIFY)),
            card(1, &block(0x90, &[])),
            secure_out(2, &h("06 00 40 05")),
            card(2, &block(0x00, &[0x90, 0x00])),
        ],
        small_ifsc(),
        |t1| assert_eq!(pin(t1, &verify(&apdu)), Ok(vec![0x90, 0x00])),
    );
}

#[test]
fn a_block_the_card_asks_for_again_is_05h_never_the_hosts_copy() {
    let apdu = h(VERIFY);
    let [a, b] = ifs();
    run(
        vec![
            a,
            b,
            secure_out(1, &structure("00 20 08", VERIFY)),
            // R(0): send I(0) again
            card(1, &block(0x81, &[])),
            secure_out(2, &h("05")),
            card(2, &block(0x90, &[])),
            secure_out(3, &h("06 00 40 05")),
            // R(1): send I(1) again
            card(3, &block(0x91, &[])),
            secure_out(4, &h("05")),
            card(4, &block(0x00, &[0x90, 0x00])),
        ],
        small_ifsc(),
        |t1| assert_eq!(pin(t1, &verify(&apdu)), Ok(vec![0x90, 0x00])),
    );
}

#[test]
fn a_cancelled_entry_is_the_failure_and_the_next_command_resynchronises() {
    let apdu = h(VERIFY);
    let [a, b] = ifs();
    let next = h("00 B0 00 00 00");
    run(
        vec![
            a,
            b,
            secure_out(1, &structure("00 00 0D", VERIFY)),
            Step::In(data_block(0, 1, 0x40, 0xEF, 0x00, &[])),
            out(2, &block(0xC0, &[])),
            card(2, &block(0xE0, &[])),
            out(3, &block(0xC1, &[0xFE])),
            card(3, &block(0xE1, &[0xFE])),
            out(4, &block(0x00, &next)),
            card(4, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            assert!(matches!(
                pin(t1, &verify(&apdu)),
                Err(Error::CommandFailed {
                    kind: ErrorKind::PinCancelled,
                    ..
                })
            ));
            let mut response = [0u8; 8];
            assert_eq!(t1.transmit(&next, &mut response), Ok(2));
        },
    );
}

#[test]
fn the_other_operations_are_not_the_callers_to_send() {
    let unreadable = PinOperation::Modify(PinModify {
        timeout_s: 0,
        format: PinFormat(0),
        block: PinBlock(0),
        length_format: PinLengthFormat(0),
        insertion_offset_old: 0,
        insertion_offset_new: 0,
        pin_max_extra_digit: [0, 0],
        confirm: ConfirmPin(0),
        entry_validation: EntryValidation(0),
        number_message: 0,
        lang_id: 0,
        tail: &[],
    });
    run(vec![], Params::DEFAULT, |t1| {
        for operation in [
            PinOperation::TransferPin,
            PinOperation::WaitIccResponse,
            PinOperation::Cancel,
            PinOperation::ResendLastIBlock { rest: &[] },
            PinOperation::SendNextPart {
                teo_prologue: [0; 3],
            },
            unreadable,
        ] {
            assert_eq!(
                pin(t1, &operation),
                Err(Error::PinOperationUnsupported {
                    operation: operation.operation()
                })
            );
        }
    });
}

#[test]
fn a_structure_longer_than_a_message_is_refused_unsent() {
    // 271 byte messages hold 261 bytes: 15 of structure and 246 of APDU
    let apdu = [0u8; 247];
    run(vec![], Params::DEFAULT, |t1| {
        assert_eq!(
            pin(t1, &verify(&apdu)),
            Err(Error::CommandTooLarge {
                needed: 262,
                max: 261
            })
        );
    });
}
