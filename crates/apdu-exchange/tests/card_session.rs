//! `card_session::CardSession` character by character. Every Answer-to-Reset, PPS frame, TPDU and block here is
//! CONSTRUCTED from the field rules of ISO/IEC 7816-3:2006 §8 to §11; none is from the standard or a device. The
//! host side of the workspace drives the same type in `ccid-usb/tests/card_session.rs`.

use apdu_core::t1::{Block, Edc, Pcb, RCode, SKind};
use apdu_core::{AtrError, AtrGroup, AtrSpec, FiDi, MAX_ATR_LEN, Pps, StatusWord};
use apdu_exchange::card_session::{
    CardMute, CardSession, CardSessionError, CardSessionEvent as Event, CardSessionStep as Step,
    ResetKind, Speed, TX_LEN,
};
use apdu_exchange::pps_card::PpsRefusal;
use apdu_exchange::t0_card::Transfer;
use apdu_exchange::t1::T1Error;

/// A session with its buffers.
struct Line {
    card: CardSession,
    response: Vec<u8>,
    tx: [u8; TX_LEN],
    command: [u8; 261],
}

impl Line {
    fn new() -> Self {
        Self {
            card: CardSession::new(),
            response: Vec::new(),
            tx: [0; TX_LEN],
            command: [0; 261],
        }
    }

    fn step(&mut self, event: Event<'_>) -> Result<Step, CardSessionError> {
        self.card
            .step(event, &self.response, &mut self.tx, &mut self.command)
    }

    fn reset(&mut self, kind: ResetKind, atr: &[u8]) -> Result<Step, CardSessionError> {
        self.step(Event::Reset { kind, atr })
    }

    fn cold(&mut self, atr: &[u8]) -> Step {
        self.reset(ResetKind::Cold, atr).unwrap()
    }

    /// Every character but the last must only be taken; returns the step of the last.
    fn feed(&mut self, bytes: &[u8]) -> Step {
        let (&last, first) = bytes.split_last().unwrap();
        for &b in first {
            assert_eq!(
                self.step(Event::Character(b)),
                Ok(Step::Receive),
                "{bytes:02X?}"
            );
        }
        self.step(Event::Character(last)).unwrap()
    }

    fn sent(&self, step: Step) -> &[u8] {
        match step {
            Step::Send { len, .. } => &self.tx[..len],
            other => panic!("nothing sent: {other:?}"),
        }
    }
}

fn atr(spec: &AtrSpec<'_>) -> Vec<u8> {
    let mut out = [0; MAX_ATR_LEN];
    let n = spec.encode_into(&mut out).unwrap();
    out[..n].to_vec()
}

fn send(len: usize, then: Option<Speed>) -> Step {
    Step::Send {
        len,
        then,
        drops_command: false,
    }
}

fn speed(ta1: u8) -> Speed {
    Speed::Values(FiDi::from_byte(ta1).unwrap())
}

const DEFAULT_SPEED: Speed = Speed::Values(FiDi::DEFAULT);

/// T=0 first and T=1, `TA1` = `13` (D = 4).
fn atr_both() -> Vec<u8> {
    atr(&AtrSpec {
        ta1: Some(0x13),
        first_protocol: Some(0),
        groups: &[AtrGroup {
            t: 1,
            ta: Some(0xFE),
            tb: Some(0x45),
            tc: None,
        }],
        ..AtrSpec::DEFAULT
    })
}

/// T=1 only, default parameters.
fn atr_t1() -> Vec<u8> {
    atr(&AtrSpec {
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    })
}

fn atr_t0() -> Vec<u8> {
    atr(&AtrSpec::DEFAULT)
}

fn pps(t: u8, ta1: Option<u8>) -> Vec<u8> {
    let p = Pps::request(t, ta1.map(|b| FiDi::from_byte(b).unwrap()), None).unwrap();
    p.encode()[..p.len()].to_vec()
}

fn block(pcb: Pcb, inf: &[u8]) -> Vec<u8> {
    let mut out = [0; 260];
    let n = Block { nad: 0, pcb, inf }
        .encode_into(Edc::Lrc, &mut out)
        .unwrap();
    out[..n].to_vec()
}

fn i_block(ns: bool, inf: &[u8]) -> Vec<u8> {
    block(Pcb::I { ns, more: false }, inf)
}

#[test]
fn a_reset_sends_the_answer_to_reset_at_the_default_speed() {
    let mut line = Line::new();
    let bytes = atr_both();
    let step = line.cold(&bytes);
    assert_eq!(step, send(bytes.len(), None));
    assert_eq!(line.sent(step), bytes);
    assert_eq!(line.card.speed(), DEFAULT_SPEED);
    assert_eq!(line.card.protocol(), None);
}

#[test]
fn before_a_cold_reset_nothing_is_taken() {
    let mut line = Line::new();
    assert_eq!(
        line.step(Event::Character(0xFF)),
        Err(CardSessionError::Inactive)
    );
    assert_eq!(
        line.reset(ResetKind::Warm, &atr_t0()),
        Err(CardSessionError::Inactive)
    );
    line.cold(&atr_t0());
    assert!(line.reset(ResetKind::Warm, &atr_t0()).is_ok());
    line.card.deactivate();
    assert_eq!(
        line.step(Event::Character(0x00)),
        Err(CardSessionError::Inactive)
    );
    assert_eq!(
        line.reset(ResetKind::Warm, &atr_t0()),
        Err(CardSessionError::Inactive)
    );
}

#[test]
fn a_pps_is_answered_and_the_speed_changes_after_the_response() {
    for t in [0, 1] {
        let mut line = Line::new();
        line.cold(&atr_both());
        let request = pps(t, Some(0x13));
        let step = line.feed(&request);
        assert_eq!(step, send(request.len(), Some(speed(0x13))));
        assert_eq!(line.sent(step), request);
        assert_eq!(line.card.protocol(), Some(t));
        assert_eq!(line.card.speed(), speed(0x13));
        assert_eq!(line.card.negotiated().unwrap().protocol, t);
    }
}

#[test]
fn a_pps_without_pps1_changes_no_speed() {
    let mut line = Line::new();
    line.cold(&atr_both());
    let step = line.feed(&pps(1, None));
    assert_eq!(step, send(3, None));
    assert_eq!(line.card.speed(), DEFAULT_SPEED);
    assert_eq!(line.card.protocol(), Some(1));
}

#[test]
fn an_erroneous_pps_leaves_the_card_mute_until_a_reset() {
    let mut line = Line::new();
    line.cold(&atr_both());
    let mut request = pps(1, Some(0x13));
    *request.last_mut().unwrap() ^= 1;
    let muted = line.feed(&request);
    assert!(matches!(
        muted,
        Step::Mute(CardMute::Pps(PpsRefusal::Malformed(_)))
    ));
    assert_eq!(line.step(Event::Character(0x00)), Ok(muted));
    assert_eq!(line.step(Event::Respond), Ok(muted));
    assert_eq!(line.card.protocol(), None);
    line.reset(ResetKind::Warm, &atr_both()).unwrap();
    assert_eq!(line.feed(&pps(1, None)), send(3, None));
}

#[test]
fn a_stalled_pps_request_is_not_answered() {
    let mut line = Line::new();
    line.cold(&atr_both());
    assert_eq!(line.step(Event::Character(0xFF)), Ok(Step::Receive));
    assert_eq!(
        line.step(Event::Timeout),
        Ok(Step::Mute(CardMute::Pps(PpsRefusal::Timeout)))
    );
}

/// Specific mode (§6.3.1): the values of `TA1` hold from the end of the Answer-to-Reset, with no PPS, and the
/// protocol is that of `TA2`, not the first offered.
#[test]
fn specific_mode_changes_speed_after_the_answer_to_reset() {
    let bytes = atr(&AtrSpec {
        ta1: Some(0x13),
        ta2: Some(0x81),
        first_protocol: Some(0),
        groups: &[AtrGroup {
            t: 1,
            ta: Some(0xFE),
            tb: None,
            tc: None,
        }],
        ..AtrSpec::DEFAULT
    });
    let mut line = Line::new();
    assert_eq!(line.cold(&bytes), send(bytes.len(), Some(speed(0x13))));
    assert_eq!(line.card.speed(), speed(0x13));
    // An S(IFS request): T=1 answers it.
    let request = block(
        Pcb::S {
            kind: SKind::Ifs,
            response: false,
        },
        &[0xFE],
    );
    let step = line.feed(&request);
    assert_eq!(line.card.protocol(), Some(1));
    assert_eq!(line.sent(step)[1], 0xE1);
}

#[test]
fn specific_mode_with_implicit_values_says_so() {
    let bytes = atr(&AtrSpec {
        ta1: Some(0x13),
        ta2: Some(0x11),
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    });
    let mut line = Line::new();
    assert_eq!(line.cold(&bytes), send(bytes.len(), Some(Speed::Implicit)));
    assert_eq!(line.card.speed(), Speed::Implicit);
    line.feed(&[0x00]);
    assert_eq!(line.card.t1_timing(), None);
    // A reset returns to Fd and Dd.
    line.reset(ResetKind::Warm, &atr_t1()).unwrap();
    assert_eq!(line.card.speed(), DEFAULT_SPEED);
}

#[test]
fn the_first_character_of_t0_is_the_class_byte() {
    let mut line = Line::new();
    line.cold(&atr_both());
    let step = line.feed(&[0x00, 0xB0, 0x00, 0x00, 0x02]);
    assert_eq!(step, Step::Header([0x00, 0xB0, 0x00, 0x00, 0x02]));
    assert_eq!(line.card.protocol(), Some(0));
    assert_eq!(
        line.step(Event::Transfer(Transfer::Outgoing)),
        Ok(Step::Command { len: 5 })
    );
    let null = line.step(Event::Null).unwrap();
    assert_eq!(line.sent(null), [0x60]);
    line.response = vec![0xAA, 0xBB, 0x90, 0x00];
    let step = line.step(Event::Respond).unwrap();
    assert_eq!(line.sent(step), [0xB0, 0xAA, 0xBB, 0x90, 0x00]);
    // T=0 does not time the interface device, and T=1's events are not its.
    assert_eq!(line.step(Event::Timeout), Ok(Step::Receive));
    for event in [Event::RequestWtx(1), Event::RequestIfs(32)] {
        assert_eq!(line.step(event), Err(CardSessionError::WrongProtocol));
    }
}

#[test]
fn a_t0_header_can_be_refused() {
    let mut line = Line::new();
    line.cold(&atr_t0());
    line.feed(&[0x00, 0x84, 0x00, 0x00, 0x08]);
    let step = line.step(Event::Refuse(StatusWord(0x6D00))).unwrap();
    assert_eq!(line.sent(step), [0x6D, 0x00]);
}

#[test]
fn an_unrecovered_character_mutes_a_t0_card() {
    for before in [&[][..], &[0x00, 0xB0]] {
        let mut line = Line::new();
        line.cold(&atr_t0());
        for &b in before {
            line.step(Event::Character(b)).unwrap();
        }
        assert_eq!(
            line.step(Event::Corrupt),
            Ok(Step::Mute(CardMute::Character))
        );
        assert_eq!(
            line.step(Event::Character(0x00)),
            Ok(Step::Mute(CardMute::Character))
        );
    }
}

#[test]
fn a_t1_block_is_assembled_from_its_characters() {
    for edc in [false, true] {
        let bytes = atr(&AtrSpec {
            first_protocol: Some(1),
            groups: &[AtrGroup {
                t: 1,
                ta: Some(0x20),
                tb: None,
                tc: edc.then_some(0x01),
            }],
            ..AtrSpec::DEFAULT
        });
        let mut line = Line::new();
        line.cold(&bytes);
        let mut frame = [0; 260];
        let n = Block {
            nad: 0,
            pcb: Pcb::I {
                ns: false,
                more: false,
            },
            inf: &[0x00, 0x84, 0x00, 0x00, 0x08],
        }
        .encode_into(if edc { Edc::Crc } else { Edc::Lrc }, &mut frame)
        .unwrap();
        assert_eq!(n, if edc { 10 } else { 9 });
        assert_eq!(line.feed(&frame[..n]), Step::Command { len: 5 });
        assert_eq!(line.command[..5], [0x00, 0x84, 0x00, 0x00, 0x08]);
    }
}

/// §11.6.3.2 rule 7.5: an invalid first block is answered with R(0), once the block is over.
#[test]
fn a_damaged_first_character_is_answered_when_the_block_has_ended() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let frame = i_block(false, &[0x00, 0x84, 0x00, 0x00]);
    assert_eq!(line.step(Event::Corrupt), Ok(Step::Receive));
    assert_eq!(line.card.protocol(), Some(1));
    // The rest of the block: nothing is sent into it.
    let step = line.feed(&frame[1..]);
    assert_eq!(line.sent(step), block(r0(RCode::EdcOrParity), &[]));
    assert_eq!(line.feed(&frame), Step::Command { len: 4 });
}

fn r0(code: RCode) -> Pcb {
    Pcb::R { nr: false, code }
}

/// §11.4.3: a length in error leaves only CWT to end the block.
#[test]
fn a_damaged_len_waits_for_the_time_out() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let frame = i_block(false, &[0x00, 0x84, 0x00, 0x00]);
    line.feed(&frame[..2]);
    assert_eq!(line.step(Event::Corrupt), Ok(Step::Receive));
    // More characters than any block holds do no harm.
    for _ in 0..400 {
        assert_eq!(line.step(Event::Character(0x00)), Ok(Step::Receive));
    }
    let step = line.step(Event::Timeout).unwrap();
    assert_eq!(line.sent(step), block(r0(RCode::EdcOrParity), &[]));
    assert_eq!(line.feed(&frame), Step::Command { len: 4 });
}

#[test]
fn a_block_that_stops_is_ended_by_the_time_out_and_silence_is_not() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let frame = i_block(false, &[0x00, 0x84, 0x00, 0x00]);
    line.feed(&frame[..5]);
    let step = line.step(Event::Timeout).unwrap();
    assert_eq!(line.sent(step), block(r0(RCode::EdcOrParity), &[]));
    assert_eq!(line.step(Event::Timeout), Ok(Step::Receive));
    assert_eq!(line.feed(&frame), Step::Command { len: 4 });
}

#[test]
fn a_command_that_did_not_fit_can_end_again_in_a_larger_buffer() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let frame = i_block(false, &[0x00, 0x84, 0x00, 0x00]);
    let (&last, first) = frame.split_last().unwrap();
    line.feed(first);
    let mut small = [0; 3];
    assert_eq!(
        line.card
            .step(Event::Character(last), &[], &mut line.tx, &mut small),
        Err(CardSessionError::T1(T1Error::CommandBufferTooSmall {
            needed: 4,
            available: 3
        }))
    );
    assert_eq!(line.feed(&[last]), Step::Command { len: 4 });
}

#[test]
fn a_short_transmit_buffer_is_refused_and_changes_nothing() {
    let mut line = Line::new();
    line.cold(&atr_t0());
    let mut small = [0; TX_LEN - 1];
    let reset = Event::Reset {
        kind: ResetKind::Cold,
        atr: &[0x00],
    };
    for event in [Event::Character(0x00), reset] {
        assert_eq!(
            line.card.step(event, &[], &mut small, &mut line.command),
            Err(CardSessionError::TxBufferTooSmall {
                available: TX_LEN - 1
            })
        );
    }
    assert_eq!(
        line.feed(&[0x00, 0x84, 0x00, 0x00, 0x08]),
        Step::Header([0x00, 0x84, 0x00, 0x00, 0x08])
    );
}

/// A reset drops the protocol, its state, a partial block, the PPS result and the speed.
#[test]
fn a_reset_drops_everything_the_session_before_left() {
    let mut line = Line::new();
    line.cold(&atr_both());
    line.feed(&pps(1, Some(0x13)));
    let frame = i_block(false, &[0x00, 0x84, 0x00, 0x00]);
    assert_eq!(line.feed(&frame), Step::Command { len: 4 });
    line.response = vec![0x90, 0x00];
    line.step(Event::Respond).unwrap();
    line.feed(&frame[..3]);
    line.reset(ResetKind::Warm, &atr_t1()).unwrap();
    assert_eq!(line.card.speed(), DEFAULT_SPEED);
    assert_eq!(line.card.negotiated(), None);
    assert_eq!(line.card.protocol(), None);
    // N(S) starts at 0 again and the three characters before the reset are forgotten.
    assert_eq!(line.feed(&frame), Step::Command { len: 4 });
}

#[test]
fn a_reset_drops_the_data_a_t0_card_held() {
    let mut line = Line::new();
    line.cold(&atr_t0());
    line.feed(&[0x00, 0xCB, 0x3F, 0xFF, 0x01]);
    line.step(Event::Transfer(Transfer::IncomingThenOutgoing))
        .unwrap();
    line.feed(&[0x5C]);
    line.response = vec![0x11, 0x22, 0x90, 0x00];
    line.step(Event::Respond).unwrap();
    assert_eq!(line.card.t0().unwrap().held_len(), 2);
    line.reset(ResetKind::Warm, &atr_t0()).unwrap();
    assert!(line.card.t0().is_none());
    // GET RESPONSE goes to the application, as to a new card.
    assert_eq!(
        line.feed(&[0x00, 0xC0, 0x00, 0x00, 0x02]),
        Step::Command { len: 5 }
    );
}

#[test]
fn an_answer_to_reset_the_session_cannot_serve_leaves_it_inactive() {
    // TD1 = 8E offers T=14; TD1 = 80, TD2 = 02 offers T=2. TCK makes both valid.
    let t14 = [0x3B, 0x80, 0x0E, 0x8E];
    let t2 = [0x3B, 0x80, 0x80, 0x02, 0x02];
    // TA2 names T=4.
    let named = atr(&AtrSpec {
        ta2: Some(0x04),
        first_protocol: Some(0),
        ..AtrSpec::DEFAULT
    });
    for (bytes, expected) in [
        (&t14[..], CardSessionError::UnsupportedProtocol { t: 14 }),
        (&t2[..], CardSessionError::UnsupportedProtocol { t: 2 }),
        (&named[..], CardSessionError::UnsupportedProtocol { t: 4 }),
        (
            &[0x3B, 0x01][..],
            CardSessionError::Atr(AtrError::Truncated),
        ),
    ] {
        let mut line = Line::new();
        line.cold(&atr_t0());
        let got = line.reset(ResetKind::Warm, bytes).unwrap_err();
        if matches!(expected, CardSessionError::Atr(_)) {
            assert!(matches!(got, CardSessionError::Atr(_)), "{got:?}");
        } else {
            assert_eq!(got, expected, "{bytes:02X?}");
        }
        assert_eq!(
            line.step(Event::Character(0x00)),
            Err(CardSessionError::Inactive)
        );
    }
}

#[test]
fn reserved_t1_bytes_and_a_reserved_ta1_in_force_are_refused() {
    let ifsc = atr(&AtrSpec {
        first_protocol: Some(1),
        groups: &[AtrGroup {
            t: 1,
            ta: Some(0xFF),
            tb: None,
            tc: None,
        }],
        ..AtrSpec::DEFAULT
    });
    // TA1 = 00 is reserved, TA2 = 00 puts it in force. `AtrSpec` may refuse to write it, so by hand.
    let ta1 = [0x3B, 0x90, 0x00, 0x10, 0x00];
    let mut line = Line::new();
    assert!(matches!(
        line.reset(ResetKind::Cold, &ifsc),
        Err(CardSessionError::T1Params(_))
    ));
    assert!(matches!(
        line.reset(ResetKind::Cold, &ta1),
        Err(CardSessionError::Ta1(_))
    ));
}

#[test]
fn chain_turns_hold_from_the_first_block_and_over_resets() {
    let mut line = Line::new();
    line.card.set_chain_turns(true);
    line.cold(&atr_t1());
    let chained = block(
        Pcb::I {
            ns: false,
            more: true,
        },
        &[0x00, 0x84],
    );
    for _ in 0..2 {
        assert_eq!(line.feed(&chained), Step::Receive);
        assert!(line.card.t1().unwrap().chain_turn().is_some());
        line.reset(ResetKind::Warm, &atr_t1()).unwrap();
    }
}

#[test]
fn an_abort_of_the_card_is_asked_through_the_session() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let chained = block(
        Pcb::I {
            ns: false,
            more: true,
        },
        &[0x00, 0x84],
    );
    line.feed(&chained);
    line.card.t1_mut().unwrap().request_abort().unwrap();
    let next = block(
        Pcb::I {
            ns: true,
            more: true,
        },
        &[0x00],
    );
    let step = line.feed(&next);
    assert_eq!(line.sent(step)[1], 0xC2);
}

#[test]
fn a_resynchronisation_reports_the_dropped_command() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    let step = line.feed(&block(
        Pcb::S {
            kind: SKind::Resynch,
            response: false,
        },
        &[],
    ));
    assert!(matches!(
        step,
        Step::Send {
            drops_command: true,
            ..
        }
    ));
}

/// §10.2: WT = WI x 960 x Fi / f with `Fi` of `TA1`, whatever PPS agreed. §11.4.3: BWT uses `Fd`; the etu is the
/// one in force.
#[test]
fn the_waiting_times_follow_the_answer_to_reset_and_the_speed() {
    // TA1 = 94: Fi = 512, Di = 8. TC2 = 20 (WI = 20).
    let bytes = atr(&AtrSpec {
        ta1: Some(0x94),
        tc2: Some(20),
        first_protocol: Some(0),
        groups: &[AtrGroup {
            t: 1,
            ta: Some(0xFE),
            tb: Some(0x45),
            tc: None,
        }],
        ..AtrSpec::DEFAULT
    });
    let mut line = Line::new();
    line.cold(&bytes);
    assert_eq!(line.card.t0_waiting_time(), None);
    // PPS1 left out: the card stays at Fd and Dd, and WT still counts with Fi = 512.
    line.feed(&pps(0, None));
    assert_eq!(line.card.t0_waiting_time().unwrap().floor(), 20 * 960 * 512);
    assert_eq!(line.card.t1_timing(), None);

    line.reset(ResetKind::Warm, &bytes).unwrap();
    line.feed(&pps(1, Some(0x94)));
    let timing = line.card.t1_timing().unwrap();
    assert_eq!(line.card.t0_waiting_time(), None);
    assert_eq!(timing.etu, FiDi::from_byte(0x94).unwrap());
    assert_eq!(timing.ratio, timing.etu);
    assert_eq!((timing.params.bwi, timing.params.cwi), (4, 5));
    assert_eq!(timing.extra_guard_time, 0);
}

/// §8.3: with T=15 indicated, `R` of the guard time is `Fi / Di` of `TA1`, not the pair in force; `N` is `TC1`.
#[test]
fn the_guard_time_ratio_is_ta1s_when_t15_is_indicated() {
    let bytes = atr(&AtrSpec {
        ta1: Some(0x94),
        tc1: Some(5),
        first_protocol: Some(1),
        groups: &[AtrGroup {
            t: 15,
            ta: Some(0x07),
            tb: None,
            tc: None,
        }],
        ..AtrSpec::DEFAULT
    });
    let mut line = Line::new();
    line.cold(&bytes);
    line.feed(&[0x00]);
    let timing = line.card.t1_timing().unwrap();
    assert_eq!(timing.etu, FiDi::DEFAULT);
    assert_eq!(timing.ratio, FiDi::from_byte(0x94).unwrap());
    assert_eq!(timing.extra_guard_time, 5);
}

/// S(ABORT response) to the card's abort of its own chained response is reported.
#[test]
fn an_aborted_response_chain_is_reported() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    line.feed(&i_block(false, &[0x00, 0xCB, 0x00, 0x00]));
    line.response = vec![0x5A; 80];
    line.step(Event::Respond).unwrap();
    line.card.t1_mut().unwrap().request_abort().unwrap();
    let step = line.feed(&block(
        Pcb::R {
            nr: true,
            code: RCode::Ack,
        },
        &[],
    ));
    assert_eq!(line.sent(step)[1], 0xC2);
    let done = line.feed(&block(
        Pcb::S {
            kind: SKind::Abort,
            response: true,
        },
        &[],
    ));
    assert_eq!(done, Step::Aborted);
}

#[test]
fn chain_turns_set_in_mid_session_reach_the_card() {
    let mut line = Line::new();
    line.cold(&atr_t1());
    line.feed(&[0x00]);
    line.step(Event::Timeout).unwrap();
    line.card.set_chain_turns(true);
    let chained = block(
        Pcb::I {
            ns: false,
            more: true,
        },
        &[0x00, 0x84],
    );
    assert_eq!(line.feed(&chained), Step::Receive);
    assert!(line.card.t1().unwrap().chain_turn().is_some());
}
