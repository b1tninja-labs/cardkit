//! `parameters_from_atr`, `select_protocol` and `Reader::set_parameters_from_atr`: the T=0 or T=1
//! structure of CCID 1.1 §6.1.7 that an Answer-to-Reset implies (ISO/IEC 7816-3:2006 §8.3, §10.2,
//! §11.4), sent only to a reader that does not negotiate by itself (CCID 1.1 §5.1, `dwFeatures`).
//!
//! Every ATR and every message is `constructed`: neither standard prints one of these. The ATR
//! bytes are assembled from §8.2 (`T0` high nibble `Y1`, `TDi` high nibble `Yi+1` and low nibble the
//! type `T`) and, wherever a type other than T=0 is offered, end with `TCK`, the exclusive or of
//! every byte after `TS` (§8.2.5). The messages are `61h` (§6.1.7): `dwLength`, `bSlot` 0, `bSeq`
//! 0, `bProtocolNum`, two RFU bytes, then the structure; the answer is `82h` (§6.2.3).

mod common;

use apdu_core::{Atr, FiDiError};
use ccid_usb::proto::{
    ClockStop, ErrorKind, ProtocolParameters, SlotError, SlotStatus, T0Parameters, T1Parameters,
};
use ccid_usb::{
    AtrParametersError, AtrParametersOutcome, Error, FiDiChoice, PpsOutcome, Reader, ReaderInfo,
    parameters_from_atr, select_protocol,
};
use common::{Script, Step, blob, blob_features_max, blob_with_class, class_with, h};

/// `TA1` 95h (Fi code 9, Di code 5), `TC1` 02h, `TC2` 0Ch, negotiable mode, T=0 only.
const T0_ATR: &str = "3B D0 95 02 C0 0C 00";
/// T=1 first offered; `TA3` `FEh`, `TB3` 75h (BWI 7, CWI 5), `TC3` 01h (CRC); `TA1` absent.
const T1_ATR: &str = "3B 80 81 71 FE 75 01 FA";
/// T=1 only, no interface byte after `TD1`: every value is a default.
const T1_DEFAULT_ATR: &str = "3B 80 01 81";
/// T=0 and T=15, first `TA` for T=15 41h (state L preferred, class A).
const STOP_L_ATR: &str = "3B 80 80 1F 41 5E";
/// As above with 81h (state H) and C1h (no preference).
const STOP_H_ATR: &str = "3B 80 80 1F 81 9E";
const STOP_ANY_ATR: &str = "3B 80 80 1F C1 DE";
/// `TA2` 10h: specific mode, bit 5 set (implicit values), T=0.
const IMPLICIT_ATR: &str = "3B 80 10 10";
/// `TA1` 13h (Fi 372, Di 4), `TD1` 11h, `TA2` 01h: specific mode, explicit values, T=1.
const SPECIFIC_T1_ATR: &str = "3B 90 13 11 01 93";

fn atr(s: &str) -> Vec<u8> {
    h(s)
}

fn derive(
    s: &str,
    t: u8,
    choice: FiDiChoice,
    stop: bool,
) -> Result<ProtocolParameters, AtrParametersError> {
    let bytes = atr(s);
    let parsed = Atr::parse(&bytes).expect("constructed ATR parses");
    parameters_from_atr(&parsed, t, choice, stop)
}

fn t0(p: ProtocolParameters) -> T0Parameters {
    match p {
        ProtocolParameters::T0(p) => p,
        ProtocolParameters::T1(_) => panic!("expected T=0"),
    }
}

fn t1(p: ProtocolParameters) -> T1Parameters {
    match p {
        ProtocolParameters::T1(p) => p,
        ProtocolParameters::T0(_) => panic!("expected T=1"),
    }
}

// ---- the derivation ------------------------------------------------------------------------

#[test]
fn a_t0_atr_gives_the_five_fields_from_ta1_tc1_and_tc2() {
    let p = t0(derive(T0_ATR, 0, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(
        p.findex_dindex, 0x95,
        "TA1 as it is: FI index 9, DI index 5"
    );
    assert_eq!(p.tcck_st0, 0x00);
    assert_eq!(p.guard_time, 0x02, "TC1 is N");
    assert_eq!(p.waiting_integer, 0x0C, "TC2 is WI");
    assert_eq!(p.clock_stop, ClockStop::NotAllowed);
}

#[test]
fn the_defaults_fill_what_the_atr_leaves_out() {
    // constructed: `3B 00` has no interface byte at all (§8.3: default Fi 372, Di 1, N 0; §10.2: WI 10)
    let p = t0(derive("3B 00", 0, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(
        p,
        T0Parameters {
            findex_dindex: 0x11,
            tcck_st0: 0,
            guard_time: 0,
            waiting_integer: 10,
            clock_stop: ClockStop::NotAllowed,
        }
    );
}

#[test]
fn a_t1_atr_gives_the_seven_fields_from_the_first_bytes_for_t1() {
    let p = t1(derive(T1_ATR, 1, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(
        p,
        T1Parameters {
            findex_dindex: 0x11,
            tcck_st1: 0x11,
            guard_time: 0,
            waiting_integers: 0x75,
            clock_stop: ClockStop::NotAllowed,
            ifsc: 0xFE,
            nad: 0x00,
        }
    );
    assert!(p.uses_crc(), "bit 1 of TC3 selects the CRC (§11.4.4)");
    assert_eq!((p.bwi(), p.cwi()), (7, 5));
}

#[test]
fn a_t1_atr_without_bytes_for_t1_has_ifsc_32_bwi_4_cwi_13_and_the_lrc() {
    let p = t1(derive(T1_DEFAULT_ATR, 1, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(p.ifsc, 32, "§11.4.2");
    assert_eq!((p.bwi(), p.cwi()), (4, 13), "§11.4.3");
    assert_eq!(p.tcck_st1, 0x10, "LRC, §11.4.4");
    assert!(!p.uses_crc());
}

#[test]
fn the_clock_stop_indicator_maps_to_the_three_ccid_values_only_if_the_reader_can_stop() {
    for (atr, want) in [
        (STOP_L_ATR, ClockStop::Low),
        (STOP_H_ATR, ClockStop::High),
        (STOP_ANY_ATR, ClockStop::LowOrHigh),
    ] {
        assert_eq!(
            t0(derive(atr, 0, FiDiChoice::Indicated, true).unwrap()).clock_stop,
            want
        );
        assert_eq!(
            t0(derive(atr, 0, FiDiChoice::Indicated, false).unwrap()).clock_stop,
            ClockStop::NotAllowed,
            "the reader lacks dwFeatures 00000100h"
        );
    }
    // no T=15 byte: the card does not support clock stop (Table 9 default)
    assert_eq!(
        t0(derive(T0_ATR, 0, FiDiChoice::Indicated, true).unwrap()).clock_stop,
        ClockStop::NotAllowed
    );
}

#[test]
fn a_card_in_negotiable_mode_may_be_asked_for_the_defaults_a_card_in_specific_mode_may_not() {
    assert_eq!(
        t0(derive(T0_ATR, 0, FiDiChoice::Default, false).unwrap()).findex_dindex,
        0x11
    );
    // TA2 present: the values TA1 indicates are the ones in force (§6.3.1, §8.3)
    assert_eq!(
        t1(derive(SPECIFIC_T1_ATR, 1, FiDiChoice::Default, false).unwrap()).findex_dindex,
        0x13
    );
}

#[test]
fn the_protocol_is_the_one_ta2_names_else_the_first_offered() {
    let b = atr(SPECIFIC_T1_ATR);
    assert_eq!(select_protocol(&Atr::parse(&b).unwrap()), Ok(1));
    let b = atr(T0_ATR);
    assert_eq!(select_protocol(&Atr::parse(&b).unwrap()), Ok(0));
    let b = atr(T1_ATR);
    assert_eq!(select_protocol(&Atr::parse(&b).unwrap()), Ok(1));
    // constructed: TD1 90h offers T=0 first, TD2 offers T=1, and TA2 01h (specific mode) names T=1;
    // TCK is 80h ^ 90h ^ 01h ^ 01h = 10h
    let b = atr("3B 80 90 01 01 10");
    assert_eq!(select_protocol(&Atr::parse(&b).unwrap()), Ok(1));
    // constructed: TD1 names T=2, which CCID 1.1 §6.1.7 has no structure for
    let b = atr("3B 80 02 82");
    assert_eq!(
        select_protocol(&Atr::parse(&b).unwrap()),
        Err(AtrParametersError::UnsupportedProtocol { t: 2 })
    );
}

#[test]
fn reserved_and_implicit_values_are_refused_not_guessed() {
    // TA1 with a reserved Di (code 0) and a reserved Fi (code 7), Tables 7 and 8
    assert_eq!(
        derive("3B 10 10", 0, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedFiDi(FiDiError::ReservedDi {
            bits: 0
        }))
    );
    assert_eq!(
        derive("3B 10 71", 0, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedFiDi(FiDiError::ReservedFi {
            bits: 7
        }))
    );
    // TC2 = 00h, §10.2
    assert_eq!(
        derive("3B D0 11 00 C0 00 00", 0, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedWi)
    );
    // first TA for T=1 = 00h, §11.4.2
    assert_eq!(
        derive("3B 80 81 71 00 75 01 04", 1, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedIfsc(0))
    );
    // first TA for T=1 = FFh, §11.4.2 (TCK is 80h ^ 81h ^ 71h ^ FFh ^ 75h ^ 01h = FBh)
    assert_eq!(
        derive("3B 80 81 71 FF 75 01 FB", 1, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedIfsc(0xFF))
    );
    // BWI = Ah, §11.4.3
    assert_eq!(
        derive("3B 80 81 71 20 A5 00 F5", 1, FiDiChoice::Indicated, false),
        Err(AtrParametersError::ReservedBwi(10))
    );
    // TA2 bit 5, §8.3
    assert_eq!(
        derive(IMPLICIT_ATR, 0, FiDiChoice::Default, false),
        Err(AtrParametersError::ImplicitParameters)
    );
    assert_eq!(
        derive(T0_ATR, 2, FiDiChoice::Indicated, false),
        Err(AtrParametersError::UnsupportedProtocol { t: 2 })
    );
}

#[test]
fn the_guard_time_and_the_checksum_bits_pass_through_untouched() {
    // constructed: TC1 FFh with T=0 (CCID: "FFh is the same as 00h") and TC3 with reserved bits set
    let p = t0(derive("3B 50 11 FF", 0, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(p.guard_time, 0xFF);
    let p = t1(derive("3B 80 81 71 20 75 00 25", 1, FiDiChoice::Indicated, false).unwrap());
    assert_eq!(p.tcck_st1, 0x10, "TC3 00h is the LRC");
}

// ---- the reader ----------------------------------------------------------------------------

const SET_T0: &str = "61 05 00 00 00 00 00 00 00 00 95 00 02 0C 00";
const SET_T1: &str = "61 07 00 00 00 00 00 01 00 00 11 11 00 75 00 FE 00";

fn reader<'a>(cfg: &[u8], steps: Vec<Step>, scratch: &'a mut [u8]) -> Reader<'a, Script> {
    Reader::from_configuration(Script::new(steps), cfg, scratch).unwrap()
}

/// constructed: dwFeatures 000200C2h, short APDU with automatic parameter negotiation (40h)
/// and parameters from the ATR (02h), the combination §5.1 requires for an APDU level.
fn negotiating_blob() -> Vec<u8> {
    blob_features_max(0x0002_0042, 271)
}

#[test]
fn a_reader_without_automatic_negotiation_gets_the_structure_and_reports_back() {
    // the standard blob has dwFeatures 001200BEh: 40h is clear, 80h (automatic PPS) is set
    let mut scratch = [0u8; 300];
    let mut r = reader(
        &blob(),
        vec![
            Step::Out(h(SET_T0)),
            Step::In(h("82 05 00 00 00 00 00 00 00 00 95 00 02 0C 00")),
            Step::Out(h("61 07 00 00 00 00 01 01 00 00 11 11 00 75 00 FE 00")),
            Step::In(h("82 07 00 00 00 00 01 00 00 01 11 11 00 75 00 FE 00")),
        ],
        &mut scratch,
    );
    let bytes = atr(T0_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    let out = r
        .set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    let AtrParametersOutcome::Applied { sent, reported } = out else {
        panic!("{out:?}");
    };
    assert_eq!(t0(sent).findex_dindex, 0x95);
    assert_eq!(reported, Some(sent));
    let bytes = atr(T1_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    let out = r
        .set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    assert!(matches!(
        out,
        AtrParametersOutcome::Applied {
            sent: ProtocolParameters::T1(_),
            ..
        }
    ));
    r.usb().finish();
}

#[test]
fn a_reader_that_negotiates_by_itself_is_sent_nothing() {
    // the script has no step: any byte sent fails the test (the pipe refuses it)
    let mut scratch = [0u8; 300];
    let mut r = reader(&negotiating_blob(), vec![], &mut scratch);
    assert!(r.info().features.auto_param_negotiation());
    for text in [T0_ATR, T1_ATR, IMPLICIT_ATR] {
        let bytes = atr(text);
        let parsed = Atr::parse(&bytes).unwrap();
        assert_eq!(
            r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated),
            Ok(AtrParametersOutcome::LeftToReader),
            "{text}"
        );
    }
    r.usb().finish();
}

#[test]
fn a_value_the_reader_will_not_change_is_the_existing_refusal_with_the_settings_it_kept() {
    // constructed from CCID 1.1 §6.2.3: bmCommandStatus 1 (bStatus 40h), bError 0Fh = offset 15, bIFSC
    let mut scratch = [0u8; 300];
    let mut r = reader(
        &blob(),
        vec![
            Step::Out(h(SET_T1)),
            Step::In(h("82 07 00 00 00 00 00 40 0F 01 11 10 00 45 00 20 00")),
        ],
        &mut scratch,
    );
    let bytes = atr(T1_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    assert_eq!(
        r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated),
        Err(Error::ParametersRefused {
            status: SlotStatus(0x40),
            error: SlotError(0x0F),
            kind: ErrorKind::BadParameterIndex(0x0F),
            current: ProtocolParameters::T1(T1Parameters {
                findex_dindex: 0x11,
                tcck_st1: 0x10,
                guard_time: 0,
                waiting_integers: 0x45,
                clock_stop: ClockStop::NotAllowed,
                ifsc: 0x20,
                nad: 0,
            }),
        })
    );
    r.usb().finish();
}

#[test]
fn an_atr_that_gives_no_structure_sends_nothing() {
    let mut scratch = [0u8; 300];
    let mut r = reader(&blob(), vec![], &mut scratch);
    let bytes = atr(IMPLICIT_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    assert_eq!(
        r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated),
        Err(Error::AtrParameters(AtrParametersError::ImplicitParameters))
    );
    r.usb().finish();
}

#[test]
fn a_protocol_the_reader_does_not_list_is_not_sent() {
    // dwProtocols (offset 6 of the class descriptor) 00000001h: T=0 only
    let cfg = blob_with_class(&class_with(6, &[1, 0, 0, 0]));
    let mut scratch = [0u8; 300];
    let mut r = reader(&cfg, vec![], &mut scratch);
    let bytes = atr(T1_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    assert_eq!(
        r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated),
        Err(Error::AtrParameters(
            AtrParametersError::ProtocolNotSupportedByReader { t: 1 }
        ))
    );
    r.usb().finish();
}

#[test]
fn clock_stop_is_requested_only_of_a_reader_that_declares_it() {
    // dwFeatures 001201BEh adds 00000100h to the standard blob; the card allows state L (41h)
    let stop = "61 05 00 00 00 00 00 00 00 00 11 00 00 0A 01";
    let no_stop = "61 05 00 00 00 00 00 00 00 00 11 00 00 0A 00";
    let answer = "82 05 00 00 00 00 00 00 00 00 11 00 00 0A 01";
    let mut scratch = [0u8; 300];
    let mut r = reader(
        &blob_features_max(0x0012_01BE, 271),
        vec![Step::Out(h(stop)), Step::In(h(answer))],
        &mut scratch,
    );
    let bytes = atr(STOP_L_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    r.usb().finish();

    let mut r = reader(
        &blob(),
        vec![
            Step::Out(h(no_stop)),
            Step::In(h("82 05 00 00 00 00 00 00 00 00 11 00 00 0A 00")),
        ],
        &mut scratch,
    );
    r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    r.usb().finish();
}

// ---- what the reader can run ---------------------------------------------------------------

/// constructed: the T=1 `SetParameters` and `Parameters` of a card without bytes for T=1.
fn t1_exchange(seq: u8, findex_dindex: u8) -> [Step; 2] {
    let f = findex_dindex;
    [
        Step::Out(h(&format!(
            "61 07 00 00 00 00 {seq:02X} 01 00 00 {f:02X} 10 00 4D 00 20 00"
        ))),
        Step::In(h(&format!(
            "82 07 00 00 00 00 {seq:02X} 00 00 01 {f:02X} 10 00 4D 00 20 00"
        ))),
    ]
}

/// What the standard blob (3580 kHz, `dwMaxDataRate` 115 200 bps) does with `text`, `steps`
/// being all that may be sent.
fn apply(text: &str, rates: &[u32], steps: Vec<Step>) -> AtrParametersOutcome {
    let mut scratch = [0u8; 300];
    let mut r = reader(&blob(), steps, &mut scratch);
    let bytes = atr(text);
    let parsed = Atr::parse(&bytes).unwrap();
    let got = if rates.is_empty() {
        r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
    } else {
        r.set_parameters_from_atr_within(&parsed, FiDiChoice::Indicated, &[], rates)
    };
    r.usb().finish();
    got.unwrap()
}

/// constructed: `TA1` 96h (Fi 512, Di 32: 223 750 bps at 3580 kHz), negotiable, T=1.
const FAST_ATR: &str = "3B 90 96 01 07";

#[test]
fn a_ta1_the_reader_cannot_run_is_not_sent_in_negotiable_mode() {
    // 512/16 is 111 875 bps, the fastest a PPS may propose under 115 200
    apply(FAST_ATR, &[], t1_exchange(0, 0x95).into());
    // the listed rates replace dwMaxDataRate
    apply(FAST_ATR, &[9_600, 90_000], t1_exchange(0, 0x98).into());
    // nothing above Fd, Dd fits: 11h
    apply(FAST_ATR, &[9_600], t1_exchange(0, 0x11).into());
}

#[test]
fn a_card_in_specific_mode_the_reader_cannot_run_is_sent_nothing() {
    // constructed: TA2 01h (can change mode) and 81h (cannot), TA1 96h
    for (text, can_change_mode) in [("3B 90 96 11 01 16", true), ("3B 90 96 11 81 96", false)] {
        assert_eq!(
            apply(text, &[], vec![]),
            AtrParametersOutcome::BeyondReader { can_change_mode },
            "{text}"
        );
    }
    // one it can run is sent as it is
    apply(SPECIFIC_T1_ATR, &[], t1_exchange(0, 0x13).into());
}

/// constructed: a TPDU level reader that leaves the PPS to the host (`dwFeatures` 0001003Eh).
fn host_pps_info() -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(0x0001_003E, 271)).unwrap()
}

#[test]
fn where_the_pps_is_the_hosts_a_negotiable_card_is_left_at_fd_and_dd() {
    // TA1 13h, which the reader could run at its default clock, but no PPS has run
    let mut scratch = [0u8; 300];
    let script = Script::new(t1_exchange(0, 0x11).into());
    let mut r = Reader::new(script, host_pps_info(), &mut scratch);
    let bytes = atr("3B 90 13 01 82");
    let parsed = Atr::parse(&bytes).unwrap();
    assert_eq!(
        r.negotiate_pps_within(&parsed, None, FiDiChoice::Indicated, &[8_000], &[]),
        Ok(PpsOutcome::BeyondReader)
    );
    r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    r.usb().finish();

    // a card in specific mode already uses TA1, so the reader is told it
    let mut r = Reader::new(
        Script::new(t1_exchange(0, 0x13).into()),
        host_pps_info(),
        &mut scratch,
    );
    let bytes = atr(SPECIFIC_T1_ATR);
    let parsed = Atr::parse(&bytes).unwrap();
    r.set_parameters_from_atr(&parsed, FiDiChoice::Indicated)
        .unwrap();
    r.usb().finish();
}

#[test]
fn a_card_of_4_mhz_is_given_01h_for_fd_and_dd_not_11h() {
    // constructed: TA1 03h is Fi 372 with f (max.) 4 MHz, Di 4
    let atr_4mhz = "3B 90 03 01 92";
    // nothing above Fd, Dd fits 9 600 bps
    apply(atr_4mhz, &[9_600], t1_exchange(0, 0x01).into());
    let p = t1(derive(atr_4mhz, 1, FiDiChoice::Default, false).unwrap());
    assert_eq!(p.findex_dindex, 0x01);
}

#[test]
fn the_listed_clocks_limit_what_set_parameters_names() {
    // TA1 13h: f (max.) 5 MHz; the only listed clock is above it
    let mut scratch = [0u8; 300];
    let mut r = reader(&blob(), t1_exchange(0, 0x11).into(), &mut scratch);
    let bytes = atr("3B 90 13 01 82");
    let parsed = Atr::parse(&bytes).unwrap();
    r.set_parameters_from_atr_within(&parsed, FiDiChoice::Indicated, &[8_000], &[])
        .unwrap();
    r.usb().finish();
}
