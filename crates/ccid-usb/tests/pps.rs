//! `Reader::negotiate_pps`: the PPS a TPDU level reader without 00000040h and 00000080h leaves to
//! the host (CCID 1.1 §5.1 footnote 4), then `SetParameters`.
//!
//! Every ATR, PPS frame and message is `constructed`. The PPS frames are `FF PPS0 (PPS1) PCK`
//! (ISO/IEC 7816-3:2006 §9.2), `PCK` the exclusive or that makes the whole frame 00.

mod common;

use apdu_core::{Atr, PpsError};
use apdu_exchange::pps::PpsFailure;
use ccid_usb::proto::{Command, CommandBody, ProtocolParameters, T1Parameters};
use ccid_usb::{AtrParametersError, Error, FiDiChoice, PpsOutcome, Reader, ReaderInfo};
use common::{
    MockError, Script, Step, blob_features_max, blob_with_class, class_with, data_block,
    encode_command, h, slot_status, xfr,
};

/// `dwFeatures` of a TPDU level reader without automatic parameters or PPS: 0001003Eh.
const PLAIN: u32 = 0x0001_003E;

/// `TA1` 13h, T=1 only.
const TA1_T1: &str = "3B 90 13 01 82";
/// T=0 first and T=1, no `TA1`.
const DUAL: &str = "3B 80 80 01 01";

fn info(features: u32) -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(features, 271)).unwrap()
}

fn t1_parameters(findex_dindex: u8) -> ProtocolParameters {
    ProtocolParameters::T1(T1Parameters {
        findex_dindex,
        tcck_st1: 0x10,
        guard_time: 0x00,
        waiting_integers: 0x4D,
        clock_stop: ccid_usb::proto::ClockStop::NotAllowed,
        ifsc: 32,
        nad: 0x00,
    })
}

/// The `SetParameters` message and the reader's `Parameters` answer with the same structure.
fn set(seq: u8, parameters: ProtocolParameters) -> [Step; 2] {
    let answer = ccid_usb::proto::Response {
        slot: 0,
        seq,
        status: ccid_usb::proto::SlotStatus(0),
        error: ccid_usb::proto::SlotError(0),
        body: ccid_usb::proto::ResponseBody::Parameters {
            protocol: Some(parameters),
        },
    };
    let mut bytes = vec![0u8; 32];
    let n = answer.encode_into(&mut bytes).unwrap();
    bytes.truncate(n);
    [
        Step::Out(encode_command(&Command {
            slot: 0,
            seq,
            body: CommandBody::SetParameters(parameters),
        })),
        Step::In(bytes),
    ]
}

fn request(frame: &str) -> Step {
    Step::Out(xfr(0, 0, 0, &h(frame)))
}

fn response(frame: &str) -> Step {
    Step::In(data_block(0, 0, 0x00, 0x00, 0x00, &h(frame)))
}

fn negotiate(
    info: ReaderInfo,
    atr: &str,
    protocol: Option<u8>,
    fi_di: FiDiChoice,
    steps: Vec<Step>,
) -> Result<PpsOutcome, Error<MockError>> {
    let bytes = h(atr);
    let atr = Atr::parse(&bytes).expect("constructed ATR parses");
    let mut scratch = [0u8; 271];
    let mut reader = Reader::new(Script::new(steps), info, &mut scratch);
    let result = reader.negotiate_pps(&atr, protocol, fi_di);
    reader.into_usb().finish();
    result
}

#[test]
fn ta1_is_proposed_in_pps1_and_the_reader_is_told_what_was_agreed() {
    let [a, b] = set(1, t1_parameters(0x13));
    let steps = vec![request("FF 11 13 FD"), response("FF 11 13 FD"), a, b];
    assert_eq!(
        negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps),
        Ok(PpsOutcome::Negotiated {
            protocol: 1,
            sent: t1_parameters(0x13),
            reported: Some(t1_parameters(0x13)),
        })
    );
}

#[test]
fn a_response_without_pps1_leaves_fd_and_dd() {
    let [a, b] = set(1, t1_parameters(0x11));
    let steps = vec![request("FF 11 13 FD"), response("FF 01 FE"), a, b];
    assert!(matches!(
        negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps),
        Ok(PpsOutcome::Negotiated { sent, .. }) if sent == t1_parameters(0x11)
    ));
}

#[test]
fn another_offered_protocol_is_asked_for_without_pps1() {
    let [a, b] = set(1, t1_parameters(0x11));
    let steps = vec![request("FF 01 FE"), response("FF 01 FE"), a, b];
    assert!(matches!(
        negotiate(info(PLAIN), DUAL, Some(1), FiDiChoice::Indicated, steps),
        Ok(PpsOutcome::Negotiated { protocol: 1, .. })
    ));
}

#[test]
fn a_reader_that_does_pps_itself_is_sent_nothing() {
    for features in [0x0001_00BE, 0x0001_007E] {
        assert_eq!(
            negotiate(info(features), TA1_T1, None, FiDiChoice::Indicated, vec![]),
            Ok(PpsOutcome::LeftToReader),
            "{features:08X}"
        );
    }
    // an APDU level reader takes no PPS TPDU, whatever its features say
    let class = class_with(common::OFF_FEATURES, &0x0002_003Eu32.to_le_bytes());
    let apdu = ReaderInfo::from_configuration_lenient(&blob_with_class(&class)).unwrap();
    assert_eq!(
        negotiate(apdu, TA1_T1, None, FiDiChoice::Indicated, vec![]),
        Ok(PpsOutcome::LeftToReader)
    );
}

#[test]
fn no_pps_is_sent_when_none_is_due() {
    // TA2 01h: specific mode
    let specific = "3B 90 13 11 01 93";
    for (atr, choice) in [
        (specific, FiDiChoice::Indicated),
        (TA1_T1, FiDiChoice::Default),
        (DUAL, FiDiChoice::Indicated),
    ] {
        assert_eq!(
            negotiate(info(PLAIN), atr, None, choice, vec![]),
            Ok(PpsOutcome::NotNeeded),
            "{atr}"
        );
    }
}

#[test]
fn a_protocol_or_a_ta1_that_cannot_be_used_is_refused_unsent() {
    let refused =
        |atr, protocol, info| match negotiate(info, atr, protocol, FiDiChoice::Indicated, vec![]) {
            Err(Error::AtrParameters(e)) => e,
            other => panic!("{other:?}"),
        };
    assert_eq!(
        refused(TA1_T1, Some(0), info(PLAIN)),
        AtrParametersError::ProtocolNotOfferedByCard { t: 0 }
    );
    assert_eq!(
        refused(DUAL, Some(15), info(PLAIN)),
        AtrParametersError::UnsupportedProtocol { t: 15 }
    );
    let mut t0_only = info(PLAIN);
    let mut class = class_with(common::OFF_FEATURES, &PLAIN.to_le_bytes());
    class[6] = 0x01;
    t0_only.protocols = ReaderInfo::from_tpdu_configuration(&blob_with_class(&class))
        .unwrap()
        .protocols;
    assert_eq!(
        refused(TA1_T1, None, t0_only),
        AtrParametersError::ProtocolNotSupportedByReader { t: 1 }
    );
    // TA1 71h: Fi code 7 is reserved
    assert!(matches!(
        refused("3B 90 71 01 E0", None, info(PLAIN)),
        AtrParametersError::ReservedFiDi(_)
    ));
    // TB3 A0h: BWI 10 is reserved, so no structure and no PPS
    assert_eq!(
        refused("3B 90 13 81 21 A0 83", None, info(PLAIN)),
        AtrParametersError::ReservedBwi(10)
    );
}

#[test]
fn a_failed_exchange_says_why_and_sets_nothing() {
    let failed = |answer: Step| {
        let [off, gone] = power_off();
        let steps = vec![request("FF 11 13 FD"), answer, off, gone];
        match negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps) {
            Err(Error::Pps(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(failed(response("")), PpsFailure::NoResponse);
    assert_eq!(failed(response("FF 11")), PpsFailure::NoResponse);
    assert_eq!(
        failed(response("FF 11 13 FD 00")),
        PpsFailure::Erroneous(PpsError::TrailingBytes)
    );
    assert_eq!(
        failed(response("FF 11 13 FC")),
        PpsFailure::Erroneous(PpsError::BadCheck)
    );
    assert!(matches!(
        failed(response("FF 11 12 FC")),
        PpsFailure::Unsuccessful(_)
    ));
    let mute = Step::In(data_block(0, 0, 0x41, 0xFE, 0x00, &[]));
    assert_eq!(failed(mute), PpsFailure::NoResponse);
    let parity = Step::In(data_block(0, 0, 0x41, 0xFD, 0x00, &[]));
    assert_eq!(failed(parity), PpsFailure::Corrupt);
}

#[test]
fn a_missing_card_is_the_readers_failure() {
    let steps = vec![
        request("FF 11 13 FD"),
        Step::In(data_block(0, 0, 0x42, 0xFE, 0x00, &[])),
    ];
    assert!(matches!(
        negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps),
        Err(Error::CommandFailed { .. })
    ));
}

/// The `IccPowerOff` that deactivates the card and the slot's answer, inactive.
fn power_off() -> [Step; 2] {
    [
        Step::Out(encode_command(&Command {
            slot: 0,
            seq: 1,
            body: CommandBody::IccPowerOff,
        })),
        Step::In(slot_status(0, 1, 0x01, 0x00, 0x00)),
    ]
}

#[test]
fn a_deactivation_that_fails_is_the_failure_reported() {
    let [off, _] = power_off();
    let steps = vec![
        request("FF 11 13 FD"),
        response(""),
        off,
        Step::In(slot_status(0, 1, 0x41, 0xFB, 0x00)),
    ];
    assert!(matches!(
        negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps),
        Err(Error::CommandFailed { .. })
    ));
}

/// `TA1` 13h is `Fi` 372, `Di` 4, `f (max.)` 5 MHz: 40 000 bps at 4 MHz is 43 010 bps.
fn within(atr: &str, clocks: &[u32], rates: &[u32], steps: Vec<Step>) -> PpsOutcome {
    with_reader(info(PLAIN), atr, clocks, rates, steps)
}

fn with_reader(
    info: ReaderInfo,
    atr: &str,
    clocks: &[u32],
    rates: &[u32],
    steps: Vec<Step>,
) -> PpsOutcome {
    let bytes = h(atr);
    let atr = Atr::parse(&bytes).expect("constructed ATR parses");
    let mut scratch = [0u8; 271];
    let mut reader = Reader::new(Script::new(steps), info, &mut scratch);
    let result = reader.negotiate_pps_within(&atr, None, FiDiChoice::Indicated, clocks, rates);
    reader.into_usb().finish();
    result.unwrap()
}

/// The exchange and `SetParameters` for a T=1 card that accepts `PPS1` = `pps1`; `pck` closes the
/// frame `FF 11 PPS1`.
fn proposed(pps1: u8, pck: u8) -> Vec<Step> {
    let frame = format!("FF 11 {pps1:02X} {pck:02X}");
    let [a, b] = set(1, t1_parameters(pps1));
    vec![request(&frame), response(&frame), a, b]
}

fn agreed() -> Vec<Step> {
    proposed(0x13, 0xFD)
}

#[test]
fn ta1_is_proposed_only_when_a_listed_clock_and_rate_can_run_it() {
    let beyond = PpsOutcome::BeyondReader;
    // the highest rate decides, and it is met exactly
    let got = within(TA1_T1, &[4_000], &[9_600, 43_010], agreed());
    assert!(matches!(got, PpsOutcome::Negotiated { .. }));
    // one below, Di 2 is proposed (21 505 bps), and below that nothing faster than Fd, Dd
    within(TA1_T1, &[4_000], &[43_009], proposed(0x12, 0xFC));
    within(TA1_T1, &[4_000], &[21_505], proposed(0x12, 0xFC));
    assert_eq!(within(TA1_T1, &[4_000], &[21_504], vec![]), beyond);
    // f (max.) is 5 MHz, and 1 MHz is the least a card may be given
    let got = within(TA1_T1, &[5_000], &[115_200], agreed());
    assert!(matches!(got, PpsOutcome::Negotiated { .. }));
    assert_eq!(within(TA1_T1, &[5_001], &[115_200], vec![]), beyond);
    assert_eq!(within(TA1_T1, &[999], &[115_200], vec![]), beyond);
    // one usable clock among several is enough
    let got = within(TA1_T1, &[8_000, 4_000], &[43_010], agreed());
    assert!(matches!(got, PpsOutcome::Negotiated { .. }));
}

#[test]
fn a_ta1_beyond_the_reader_is_lowered_to_the_fastest_pair_it_can_run() {
    // TA1 96h: Fi 512, Di 32, 5 MHz. At 4 MHz: 512/12 is 93 750 bps, 512/16 is 125 000.
    let atr = "3B 90 96 01 07";
    within(atr, &[4_000], &[115_200], proposed(0x98, 0x76));
    // 372/8 (86 021) is faster than 512/8, and 512/12 is now too fast; F = 372 is the code 1
    within(atr, &[4_000], &[90_000], proposed(0x14, 0xFA));
    // TA1 38h: Fi 744, Di 12, 8 MHz. 558/8 (114 695) lies between Fd and Fi.
    let atr = "3B 90 38 01 A9";
    within(atr, &[8_000], &[120_000], proposed(0x24, 0xCA));
    // 372/4 and 744/8 are one etu: the smaller F
    within(atr, &[8_000], &[100_000], proposed(0x13, 0xFD));
    // TA1 03h: the card's own code for 372 carries f (max.) 4 MHz and is kept
    let atr = "3B 90 03 01 92";
    within(atr, &[4_000], &[21_505], proposed(0x02, 0xEC));
}

#[test]
fn no_pps_proposes_an_f_above_fi() {
    // 1116/4 is faster than 372/1 and slow enough for 21 000 bps, but TA1 13h says Fi 372
    let got = within(TA1_T1, &[4_000], &[21_000], vec![]);
    assert_eq!(got, PpsOutcome::BeyondReader);
}

#[test]
fn a_reader_without_automatic_baud_rate_keeps_the_etu_of_fd_and_dd() {
    // 00000020h cleared: CCID 1.1 §5.1 footnote 3 leaves the rate to PC_to_RDR_Escape
    let fixed = PLAIN & !0x20;
    let got = with_reader(info(fixed), TA1_T1, &[], &[], vec![]);
    assert_eq!(got, PpsOutcome::BeyondReader);
    // TA1 32h is Fi 744, Di 2: the same 372 cycles
    let got = with_reader(
        info(fixed),
        "3B 90 32 01 A3",
        &[],
        &[],
        proposed(0x32, 0xDC),
    );
    assert!(matches!(got, PpsOutcome::Negotiated { .. }));
}

#[test]
fn a_reader_without_automatic_clock_change_is_judged_at_its_default_clock() {
    // 8 MHz is above f (max.), so a reader that can change to it cannot run TA1 13h
    let got = with_reader(info(PLAIN), TA1_T1, &[8_000], &[], vec![]);
    assert_eq!(got, PpsOutcome::BeyondReader);
    // 00000010h cleared: the list is of no use, the card stays at 3 580 kHz
    let got = with_reader(info(PLAIN & !0x10), TA1_T1, &[8_000], &[], agreed());
    assert!(matches!(got, PpsOutcome::Negotiated { .. }));
}

#[test]
fn without_lists_the_descriptor_limits_ta1() {
    // dwDefaultClock 3580 kHz: TA1 13h is 38 494 bps; a dwMaxDataRate one below gives Di 2
    let limited = |rate: u32| {
        let mut class = class_with(23, &rate.to_le_bytes());
        class[40..44].copy_from_slice(&PLAIN.to_le_bytes());
        ReaderInfo::from_tpdu_configuration(&blob_with_class(&class)).unwrap()
    };
    let run =
        |rate, steps| negotiate(limited(rate), TA1_T1, None, FiDiChoice::Indicated, steps).unwrap();
    run(38_493, proposed(0x12, 0xFC));
    assert_eq!(run(19_000, vec![]), PpsOutcome::BeyondReader);
    assert!(matches!(
        run(38_494, agreed()),
        PpsOutcome::Negotiated { .. }
    ));
}

#[test]
fn another_protocol_is_still_asked_for_when_ta1_is_beyond_the_reader() {
    // T=0 first, T=1 offered, TA1 13h
    let [a, b] = set(1, t1_parameters(0x11));
    let steps = vec![request("FF 01 FE"), response("FF 01 FE"), a, b];
    let bytes = h("3B 90 13 80 01 02");
    let atr = Atr::parse(&bytes).expect("constructed ATR parses");
    let mut scratch = [0u8; 271];
    let mut reader = Reader::new(Script::new(steps), info(PLAIN), &mut scratch);
    let got = reader.negotiate_pps_within(&atr, Some(1), FiDiChoice::Indicated, &[8_000], &[]);
    reader.into_usb().finish();
    assert!(matches!(
        got,
        Ok(PpsOutcome::Negotiated { sent, .. }) if sent == t1_parameters(0x11)
    ));
}

#[test]
fn a_card_of_4_mhz_keeps_01h_when_only_the_protocol_changes() {
    // constructed: TA1 03h (f (max.) 4 MHz), T=0 first and T=1; 9 600 bps runs nothing faster
    let [a, b] = set(1, t1_parameters(0x01));
    let steps = vec![request("FF 01 FE"), response("FF 01 FE"), a, b];
    let bytes = h("3B 90 03 80 01 12");
    let atr = Atr::parse(&bytes).expect("constructed ATR parses");
    let mut scratch = [0u8; 271];
    let mut reader = Reader::new(Script::new(steps), info(PLAIN), &mut scratch);
    let got = reader.negotiate_pps_within(&atr, Some(1), FiDiChoice::Indicated, &[], &[9_600]);
    reader.into_usb().finish();
    assert!(matches!(got, Ok(PpsOutcome::Negotiated { .. })));
}

#[test]
fn a_refused_set_parameters_after_the_pps_deactivates_the_card() {
    // constructed: bmCommandStatus 1, bError 0Ah (offset 10, bmFindexDindex), old settings
    let [sent, _] = set(1, t1_parameters(0x13));
    let refusal = || Step::In(h("82 07 00 00 00 00 01 40 0A 01 11 10 00 4D 00 20 00"));
    let off = || {
        Step::Out(encode_command(&Command {
            slot: 0,
            seq: 2,
            body: CommandBody::IccPowerOff,
        }))
    };
    let run = |gone: Step| {
        let steps = vec![
            request("FF 11 13 FD"),
            response("FF 11 13 FD"),
            match &sent {
                Step::Out(bytes) => Step::Out(bytes.clone()),
                _ => unreachable!(),
            },
            refusal(),
            off(),
            gone,
        ];
        negotiate(info(PLAIN), TA1_T1, None, FiDiChoice::Indicated, steps)
    };
    assert!(matches!(
        run(Step::In(slot_status(0, 2, 0x01, 0x00, 0x00))),
        Err(Error::ParametersRefused { .. })
    ));
    // a deactivation that fails is the failure reported
    assert!(matches!(
        run(Step::In(slot_status(0, 2, 0x41, 0xFB, 0x00))),
        Err(Error::CommandFailed { .. })
    ));
}
