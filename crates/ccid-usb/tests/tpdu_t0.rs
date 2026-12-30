//! TPDU level readers with a T=0 card: `T0Reader`, the APDU to TPDU mapping over
//! `PC_to_RDR_XfrBlock`.
//!
//! Every byte string is `constructed`: the TPDU formats are CCID 1.1 §3.2.1 (`CLA INS P1 P2`,
//! `... Le`, `... Lc Data`), the sequences §7.4, the mapping ISO/IEC 7816-3:2006 §12.2.

mod common;

use apdu_exchange::t0_driver::{DriverError, GetResponseLe, T0Options};
use apdu_exchange::{Capabilities, Chaining, Policy, Transmit};
use ccid_usb::proto::{Command, CommandBody, ErrorKind};
use ccid_usb::{Error, Reader, ReaderInfo, SetupError, T0Reader};
use common::{
    MockError, Script, Step, blob, blob_features_max, blob_with_class, data_block, encode_command,
    h, slot_status, xfr,
};

/// `dwFeatures` of a TPDU level reader: 000100BEh.
const TPDU: u32 = 0x0001_00BE;

fn info() -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, 271)).unwrap()
}

/// The host's `XfrBlock` carrying one TPDU.
fn out(seq: u8, tpdu: &str) -> Step {
    Step::Out(xfr(0, seq, 0, &h(tpdu)))
}

fn card(seq: u8, answer: &str) -> Step {
    Step::In(data_block(0, seq, 0x00, 0x00, 0x00, &h(answer)))
}

/// One exchange of `command` with a scripted reader, `out_len` bytes of response buffer.
fn run_with(
    steps: Vec<Step>,
    options: T0Options,
    envelope: &mut [u8],
    command: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, Error<MockError>> {
    let mut scratch = [0u8; 271];
    let reader = Reader::new(Script::new(steps), info(), &mut scratch);
    let mut t0 = T0Reader::new(reader, options)
        .unwrap()
        .with_envelope_buffer(envelope);
    let mut response = vec![0u8; out_len];
    let result = t0.transmit(command, &mut response);
    t0.into_reader().into_usb().finish();
    result.map(|n| response[..n].to_vec())
}

fn run(steps: Vec<Step>, command: &str) -> Result<Vec<u8>, Error<MockError>> {
    run_with(steps, T0Options::DEFAULT, &mut [], &h(command), 600)
}

#[test]
fn case_1_is_the_four_header_bytes() {
    let steps = vec![out(0, "00 44 00 00"), card(0, "90 00")];
    assert_eq!(run(steps, "00 44 00 00"), Ok(h("90 00")));
}

#[test]
fn case_2_sends_the_le_and_takes_the_data() {
    let steps = vec![out(0, "00 B0 00 00 02"), card(0, "AA BB 90 00")];
    assert_eq!(run(steps, "00 B0 00 00 02"), Ok(h("AA BB 90 00")));
    // Le 00 is 256: five bytes, and the card may send fewer
    let steps = vec![out(0, "00 B0 00 00 00"), card(0, "AA BB CC 90 00")];
    assert_eq!(run(steps, "00 B0 00 00 00"), Ok(h("AA BB CC 90 00")));
    // a card that rejects the command sends the status alone
    let steps = vec![out(0, "00 B0 00 00 02"), card(0, "6A 82")];
    assert_eq!(run(steps, "00 B0 00 00 02"), Ok(h("6A 82")));
}

#[test]
fn a_wrong_le_is_re_issued_with_sw2_and_cut_to_ne() {
    let steps = vec![
        out(0, "00 CA 00 00 02"),
        card(0, "6C 04"),
        out(1, "00 CA 00 00 04"),
        card(1, "01 02 03 04 90 00"),
    ];
    assert_eq!(run(steps, "00 CA 00 00 02"), Ok(h("01 02 90 00")));
}

#[test]
fn case_3_sends_lc_and_the_data() {
    let steps = vec![out(0, "00 D6 00 00 03 01 02 03"), card(0, "90 00")];
    assert_eq!(run(steps, "00 D6 00 00 03 01 02 03"), Ok(h("90 00")));
}

#[test]
fn case_4_cuts_the_le_and_fetches_with_get_response() {
    let steps = vec![
        out(0, "00 A4 04 00 02 3F 00"),
        card(0, "61 02"),
        out(1, "00 C0 00 00 02"),
        card(1, "6F 00 90 00"),
    ];
    assert_eq!(run(steps, "00 A4 04 00 02 3F 00 00"), Ok(h("6F 00 90 00")));
    // 9000 to the data: GET RESPONSE with the Le of the command (case 4S.2)
    let steps = vec![
        out(0, "00 A4 04 00 02 3F 00"),
        card(0, "90 00"),
        out(1, "00 C0 00 00 04"),
        card(1, "01 02 03 04 90 00"),
    ];
    assert_eq!(
        run(steps, "00 A4 04 00 02 3F 00 04"),
        Ok(h("01 02 03 04 90 00"))
    );
}

#[test]
fn every_61xx_is_followed_and_the_data_joined() {
    let steps = vec![
        out(0, "00 B0 00 00 00"),
        card(0, "01 61 02"),
        out(1, "00 C0 00 00 02"),
        card(1, "02 03 61 01"),
        out(2, "00 C0 00 00 01"),
        card(2, "04 90 00"),
    ];
    assert_eq!(run(steps, "00 B0 00 00 00"), Ok(h("01 02 03 04 90 00")));
}

#[test]
fn the_options_choose_the_le_of_get_response() {
    let steps = vec![
        out(0, "00 B0 00 00 02"),
        card(0, "61 05"),
        out(1, "00 C0 00 00 02"),
        card(1, "01 02 90 00"),
    ];
    let options = T0Options::DEFAULT.with_get_response_le(GetResponseLe::MinNeNx);
    assert_eq!(
        run_with(steps, options, &mut [], &h("00 B0 00 00 02"), 600),
        Ok(h("01 02 90 00"))
    );
}

#[test]
fn a_command_whose_own_ins_is_c0_still_sends_its_data() {
    let steps = vec![out(0, "80 C0 00 00 02 AA BB"), card(0, "90 00")];
    assert_eq!(run(steps, "80 C0 00 00 02 AA BB"), Ok(h("90 00")));
}

/// An extended case 3 command with 300 data bytes, its bytes and its two ENVELOPE TPDUs.
fn long_command() -> (Vec<u8>, String, String) {
    let data = [0x5Au8; 300];
    let mut command = h("00 DA 00 00 00 01 2C");
    command.extend_from_slice(&data);
    let hex = |b: &[u8]| {
        let words: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
        words.join(" ")
    };
    let first = format!("00 C2 00 00 FF {}", hex(&command[..255]));
    let second = format!("00 C2 00 00 34 {}", hex(&command[255..]));
    (command, first, second)
}

#[test]
fn more_than_255_data_bytes_go_by_envelope() {
    let (command, first, second) = long_command();
    let steps = vec![
        out(0, &first),
        card(0, "90 00"),
        out(1, &second),
        card(1, "90 00"),
    ];
    let mut envelope = [0u8; 307];
    assert_eq!(
        run_with(steps, T0Options::DEFAULT, &mut envelope, &command, 16),
        Ok(h("90 00"))
    );
}

#[test]
fn envelope_needs_the_buffer_and_the_policy() {
    let (command, _, _) = long_command();
    assert!(matches!(
        run_with(vec![], T0Options::DEFAULT, &mut [0u8; 306], &command, 16),
        Err(Error::T0(DriverError::Apdu(_)))
    ));
    let never = T0Options::DEFAULT.with_policy(Policy::DEFAULT.with_chaining(Chaining::Never));
    assert_eq!(
        run_with(vec![], never, &mut [0u8; 307], &command, 16),
        Err(Error::T0(DriverError::ChainingNotAllowed { data_len: 300 }))
    );
}

#[test]
fn a_null_procedure_byte_is_the_readers_time_extension() {
    let steps = vec![
        out(0, "00 B0 00 00 01"),
        Step::In(data_block(0, 0, 0x80, 0x01, 0x00, &[])),
        card(0, "07 90 00"),
    ];
    assert_eq!(run(steps, "00 B0 00 00 01"), Ok(h("07 90 00")));
}

#[test]
fn an_answer_that_is_not_data_and_a_status_is_refused() {
    let case_3 = "00 D6 00 00 01 AA";
    let sent_3 = "00 D6 00 00 01 AA";
    let case_2 = "00 B0 00 00 02";
    for (command, tpdu, answer) in [
        // data in answer to a command that sends it
        (case_3, sent_3, "01 90 00"),
        // more than Le
        (case_2, case_2, "01 02 03 90 00"),
        // no status
        (case_2, case_2, "90"),
        // 60h is the NULL byte, and 12h no status byte
        (case_2, case_2, "60 00"),
        (case_2, case_2, "12 00"),
    ] {
        let len = h(answer).len();
        let steps = vec![out(0, tpdu), card(0, answer)];
        assert_eq!(
            run(steps, command),
            Err(Error::T0Response { len }),
            "{answer}"
        );
    }
}

#[test]
fn a_response_that_does_not_fit_is_an_error() {
    let steps = vec![out(0, "00 B0 00 00 02"), card(0, "01 02 90 00")];
    assert_eq!(
        run_with(steps, T0Options::DEFAULT, &mut [], &h("00 B0 00 00 02"), 3),
        Err(Error::ResponseTooLarge {
            needed: 4,
            capacity: 3
        })
    );
    // no room for what the TPDU asks of the card: nothing is sent
    assert_eq!(
        run_with(vec![], T0Options::DEFAULT, &mut [], &h("00 B0 00 00 02"), 1),
        Err(Error::ResponseTooLarge {
            needed: 2,
            capacity: 1
        })
    );
}

#[test]
fn bytes_that_are_no_command_apdu_are_refused_unsent() {
    assert!(matches!(run(vec![], "00 B0"), Err(Error::CommandApdu(_))));
}

#[test]
fn a_failed_tpdu_is_the_readers_failure() {
    let steps = vec![
        out(0, "00 44 00 00"),
        // HW_ERROR, not a mute card: nothing more is sent
        Step::In(data_block(0, 0, 0x40, 0xFB, 0x00, &[])),
    ];
    assert!(matches!(
        run(steps, "00 44 00 00"),
        Err(Error::CommandFailed { .. })
    ));
}

#[test]
fn the_capabilities_say_the_host_side_resolves_and_count_the_envelope_buffer() {
    let mut scratch = [0u8; 271];
    let reader = Reader::new(Script::new(vec![]), info(), &mut scratch);
    let t0 = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
    let base = Capabilities::EXTENDED_APDU.with_reader_resolves(true);
    assert_eq!(t0.capabilities(), base.with_max_command(264));
    let mut envelope = [0u8; 1007];
    let t0 = t0.with_envelope_buffer(&mut envelope);
    assert_eq!(t0.capabilities(), base.with_max_command(1009));
}

#[test]
fn the_t0_reader_needs_a_tpdu_reader_with_t0_and_room_for_a_tpdu() {
    let build = |info: ReaderInfo| {
        let mut scratch = [0u8; 271];
        let reader = Reader::new(Script::new(vec![]), info, &mut scratch);
        T0Reader::new(reader, T0Options::DEFAULT).map(|_| ())
    };
    let apdu = ReaderInfo::from_configuration(&blob()).unwrap();
    assert_eq!(build(apdu), Err(SetupError::NotTpduLevel));

    let mut class = common::class_with(common::OFF_FEATURES, &TPDU.to_le_bytes());
    class[6] = 0x02;
    let t1_only = ReaderInfo::from_tpdu_configuration(&blob_with_class(&class)).unwrap();
    assert_eq!(build(t1_only), Err(SetupError::T0NotSupported));

    let room = |max| ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, max)).unwrap();
    assert_eq!(
        build(room(269)),
        Err(SetupError::BlockTooSmall { room: 259 })
    );
    assert_eq!(build(room(270)), Ok(()));
}

/// The `IccPowerOff` after the TPDU of `seq` 0.
fn power_off() -> Step {
    Step::Out(encode_command(&Command {
        slot: 0,
        seq: 1,
        body: CommandBody::IccPowerOff,
    }))
}

#[test]
fn a_mute_card_is_deactivated_and_the_tpdus_failure_returned() {
    let steps = vec![
        out(0, "00 44 00 00"),
        // bStatus 40h: failed, a card present and active; bError FEh ICC_MUTE
        Step::In(data_block(0, 0, 0x40, 0xFE, 0x00, &[])),
        power_off(),
        Step::In(slot_status(0, 1, 0x01, 0x00, 0x00)),
    ];
    assert!(matches!(
        run(steps, "00 44 00 00"),
        Err(Error::CommandFailed {
            kind: ErrorKind::IccMute,
            ..
        })
    ));
}

#[test]
fn a_mute_answer_with_no_card_is_not_followed_by_a_power_off() {
    let steps = vec![
        out(0, "00 44 00 00"),
        Step::In(data_block(0, 0, 0x42, 0xFE, 0x00, &[])),
    ];
    assert!(matches!(
        run(steps, "00 44 00 00"),
        Err(Error::CommandFailed { .. })
    ));
}

#[test]
fn a_deactivation_of_a_mute_card_that_fails_is_reported() {
    let steps = vec![
        out(0, "00 44 00 00"),
        Step::In(data_block(0, 0, 0x40, 0xFE, 0x00, &[])),
        power_off(),
        Step::In(slot_status(0, 1, 0x41, 0xFB, 0x00)),
    ];
    assert!(matches!(
        run(steps, "00 44 00 00"),
        Err(Error::CommandFailed {
            kind: ErrorKind::HwError,
            ..
        })
    ));
}
