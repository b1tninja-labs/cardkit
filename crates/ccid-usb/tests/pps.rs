//! `Reader::negotiate_pps`: the PPS a TPDU level reader without 00000040h and 00000080h leaves to
//! the host (CCID 1.1 §5.1 footnote 4), then `SetParameters`.
//!
//! Every ATR, PPS frame and message is `constructed`. The PPS frames are `FF PPS0 (PPS1) PCK`
//! (ISO/IEC 7816-3:2006 §9.2), `PCK` the exclusive or that makes the whole frame 00.

mod common;

use apdu_core::{Atr, PpsError};
use apdu_exchange::pps::PpsFailure;
use ccid_proto::{Command, CommandBody, ProtocolParameters, T1Parameters};
use ccid_usb::{AtrParametersError, Error, FiDiChoice, PpsOutcome, Reader, ReaderInfo};
use common::{
    MockError, Script, Step, blob_features_max, blob_with_class, class_with, data_block,
    encode_command, h, xfr,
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
        clock_stop: ccid_proto::ClockStop::NotAllowed,
        ifsc: 32,
        nad: 0x00,
    })
}

/// The `SetParameters` message and the reader's `Parameters` answer with the same structure.
fn set(seq: u8, parameters: ProtocolParameters) -> [Step; 2] {
    let answer = ccid_proto::Response {
        slot: 0,
        seq,
        status: ccid_proto::SlotStatus(0),
        error: ccid_proto::SlotError(0),
        body: ccid_proto::ResponseBody::Parameters {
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
        let steps = vec![request("FF 11 13 FD"), answer];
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
