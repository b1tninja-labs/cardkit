//! The card side of T=0, byte by byte and against the interface-device side of this crate.
//!
//! Every byte here is CONSTRUCTED from the rules of ISO/IEC 7816-3:2006 §10.3 and §12.2: headers, data,
//! response values and status words. None is taken from the standard's examples or from a real card.

use std::collections::VecDeque;

use apdu_core::{Command, StatusWord};
use apdu_exchange::t0::{Event, Step};
use apdu_exchange::t0_card::{
    CardError, CardEvent, CardStep, MAX_COMMAND_LEN, T0Card, TX_LEN, Transfer,
};
use apdu_exchange::t0_driver::{GetResponseLe, T0Driver, T0Options};
use apdu_exchange::{
    Buffers, Capabilities, Error, GetResponseCla, Oversize, Policy, Transmit, WrongLe, exchange,
};

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn apdu(data: &[u8], sw: u16) -> Vec<u8> {
    let mut v = data.to_vec();
    v.extend_from_slice(&sw.to_be_bytes());
    v
}

/// A card with its buffers and the response APDU the application last gave.
struct Rig {
    card: T0Card,
    tx: [u8; TX_LEN],
    command: Vec<u8>,
    response: Vec<u8>,
}

impl Rig {
    fn new() -> Self {
        Self {
            card: T0Card::new(),
            tx: [0; TX_LEN],
            command: vec![0; MAX_COMMAND_LEN],
            response: Vec::new(),
        }
    }

    fn step(&mut self, event: CardEvent) -> Result<CardStep, CardError> {
        self.card
            .step(event, &self.response, &mut self.tx, &mut self.command)
    }

    /// Feeds characters; all but the last must ask for more.
    fn chars(&mut self, bytes: &[u8]) -> CardStep {
        let (last, first) = bytes.split_last().unwrap();
        for &b in first {
            assert_eq!(self.step(CardEvent::Character(b)), Ok(CardStep::Receive));
        }
        self.step(CardEvent::Character(*last)).unwrap()
    }

    fn sent(&self, step: CardStep) -> Vec<u8> {
        let CardStep::Send { len } = step else {
            panic!("{step:?}");
        };
        self.tx[..len].to_vec()
    }

    /// A header, classified; returns the step after [`CardEvent::Transfer`].
    fn header(&mut self, header: [u8; 5], transfer: Transfer) -> CardStep {
        assert_eq!(self.chars(&header), CardStep::Header(header));
        self.step(CardEvent::Transfer(transfer)).unwrap()
    }

    fn command_apdu(&self, step: CardStep) -> Vec<u8> {
        let CardStep::Command { len } = step else {
            panic!("{step:?}");
        };
        self.command[..len].to_vec()
    }

    fn respond(&mut self, data: &[u8], sw: u16) -> Vec<u8> {
        self.response = apdu(data, sw);
        let step = self.step(CardEvent::Respond).unwrap();
        self.sent(step)
    }

    /// Sends a header that fetches held data and returns what the card sends.
    fn fetch(&mut self, header: [u8; 5]) -> Vec<u8> {
        let step = self.chars(&header);
        self.sent(step)
    }

    /// A case 4 command with one data byte, answered with `data` and `sw`: returns the status sent.
    fn case_4(&mut self, data: &[u8], sw: u16) -> Vec<u8> {
        let step = self.header([0x00, 0xCB, 0x3F, 0xFF, 1], Transfer::IncomingThenOutgoing);
        assert_eq!(self.sent(step), [0xCB]);
        let step = self.chars(&[0xAA]);
        assert_eq!(
            self.command_apdu(step),
            [0x00, 0xCB, 0x3F, 0xFF, 1, 0xAA, 0x00]
        );
        self.respond(data, sw)
    }
}

fn get_response(cla: u8, p3: u8) -> [u8; 5] {
    [cla, 0xC0, 0x00, 0x00, p3]
}

/// `INS`, the bytes, `SW1 SW2`.
fn outgoing(ins: u8, data: &[u8], sw: u16) -> Vec<u8> {
    let mut v = vec![ins];
    v.extend(apdu(data, sw));
    v
}

#[test]
fn case_1_has_no_ack_and_hands_over_four_bytes() {
    for transfer in [Transfer::Incoming, Transfer::IncomingThenOutgoing] {
        let mut rig = Rig::new();
        let step = rig.header([0x00, 0x20, 0x00, 0x80, 0], transfer);
        assert_eq!(rig.command_apdu(step), [0x00, 0x20, 0x00, 0x80]);
        assert_eq!(rig.respond(&[], 0x63C3), [0x63, 0xC3]);
    }
}

#[test]
fn case_3_is_acknowledged_and_hands_over_the_data_without_an_le() {
    let data = pattern(255);
    let mut rig = Rig::new();
    let step = rig.header([0x00, 0x20, 0x00, 0x80, 255], Transfer::Incoming);
    assert_eq!(rig.sent(step), [0x20]);
    let step = rig.chars(&data);
    let command = rig.command_apdu(step);
    assert_eq!(command[..5], [0x00, 0x20, 0x00, 0x80, 255]);
    assert_eq!(command[5..], data[..]);
    assert_eq!(rig.respond(&[], 0x9000), [0x90, 0x00]);
    // The longest case 4S command fills the buffer exactly.
    let step = rig.header(
        [0x00, 0xCB, 0x3F, 0xFF, 255],
        Transfer::IncomingThenOutgoing,
    );
    assert_eq!(rig.sent(step), [0xCB]);
    let step = rig.chars(&data);
    assert_eq!(
        step,
        CardStep::Command {
            len: MAX_COMMAND_LEN
        }
    );
    assert_eq!(rig.command[MAX_COMMAND_LEN - 1], 0);
}

#[test]
fn case_4_data_waits_for_get_response_and_the_status_follows_the_last_byte() {
    for (len, first_sw2) in [(1, 1), (16, 16), (255, 255), (256, 0x00), (257, 0x00)] {
        let data = pattern(len);
        let mut rig = Rig::new();
        assert_eq!(rig.case_4(&data, 0x6282), [0x61, first_sw2], "{len}");
        assert_eq!(rig.card.held_len(), len);
        let n = len.min(256);
        let sw = if len > n { 0x6101 } else { 0x6282 };
        let got = rig.fetch(get_response(0x00, u8::try_from(n & 0xFF).unwrap()));
        assert_eq!(got, outgoing(0xC0, &data[..n], sw), "{len}");
        if len > n {
            assert_eq!(
                rig.fetch(get_response(0x00, 1)),
                outgoing(0xC0, &data[n..], 0x6282)
            );
        }
        assert_eq!(rig.card.held_len(), 0);
    }
}

#[test]
fn an_application_that_says_61xx_is_asked_for_the_rest() {
    let data = pattern(256);
    let mut rig = Rig::new();
    assert_eq!(rig.case_4(&data, 0x6110), [0x61, 0x00]);
    assert_eq!(
        rig.fetch(get_response(0x00, 0)),
        outgoing(0xC0, &data, 0x6110)
    );
    // Nothing is held: GET RESPONSE goes to the application, with its direction known.
    let step = rig.chars(&get_response(0x00, 0x10));
    assert_eq!(rig.command_apdu(step), get_response(0x00, 0x10));
    assert_eq!(
        rig.respond(&data[..16], 0x9000),
        outgoing(0xC0, &data[..16], 0x9000)
    );
}

#[test]
fn get_response_takes_less_with_61xx_and_more_is_6cxx() {
    let data = pattern(40);
    let mut rig = Rig::new();
    assert_eq!(rig.case_4(&data, 0x9000), [0x61, 40]);
    assert_eq!(rig.fetch(get_response(0x00, 41)), [0x6C, 40]);
    // P3 = 00 asks for 256.
    assert_eq!(rig.fetch(get_response(0x00, 0)), [0x6C, 40]);
    assert_eq!(
        rig.fetch(get_response(0x00, 10)),
        outgoing(0xC0, &data[..10], 0x611E)
    );
    assert_eq!(rig.fetch(get_response(0x00, 31)), [0x6C, 30]);
    assert_eq!(
        rig.fetch(get_response(0x00, 30)),
        outgoing(0xC0, &data[10..], 0x9000)
    );
}

#[test]
fn an_aborted_process_sends_no_data() {
    for sw in [0x6400, 0x6581, 0x6982, 0x6F00] {
        let mut rig = Rig::new();
        assert_eq!(rig.case_4(&[1, 2], sw), sw.to_be_bytes());
        assert_eq!(rig.card.held_len(), 0);
    }
    for sw in [0x63C1, 0x9001] {
        let mut rig = Rig::new();
        assert_eq!(rig.case_4(&[1, 2], sw), [0x61, 2]);
    }
}

/// Nothing was held, so a header the card refuses itself drops nothing.
#[test]
fn an_empty_hold_followed_by_a_refused_header_is_no_drop() {
    let mut rig = Rig::new();
    assert_eq!(rig.case_4(&[], 0x9000), [0x90, 0x00]);
    let step = rig.chars(&[0xFF, 0x20, 0x00, 0x80, 0x00]);
    assert_eq!(rig.sent(step), [0x6E, 0x00]);
    assert_ne!(
        rig.chars(&get_response(0x00, 16)),
        CardStep::Send { len: 2 }
    );
}

#[test]
fn a_case_4_command_with_9000_and_no_data_still_takes_a_get_response() {
    let mut rig = Rig::new();
    assert_eq!(rig.case_4(&[], 0x9000), [0x90, 0x00]);
    assert_eq!(rig.card.held_len(), 0);
    assert_eq!(rig.fetch(get_response(0x00, 16)), [0x90, 0x00]);
    // Once. The next GET RESPONSE is the application's.
    let again = get_response(0x00, 16);
    let step = rig.chars(&again);
    assert_eq!(rig.command_apdu(step), again);
    // Not after a warning, and not after a command without response data.
    let mut rig = Rig::new();
    assert_eq!(rig.case_4(&[], 0x6300), [0x63, 0x00]);
    let step = rig.chars(&again);
    assert_eq!(rig.command_apdu(step), again);
    let mut rig = Rig::new();
    let step = rig.header([0x00, 0x20, 0x00, 0x80, 1], Transfer::Incoming);
    rig.sent(step);
    rig.chars(&[1]);
    rig.respond(&[], 0x9000);
    let step = rig.chars(&again);
    assert_eq!(rig.command_apdu(step), again);
}

#[test]
fn case_2_with_exactly_ne_bytes_is_one_tpdu() {
    for (p3, ne) in [(1, 1), (255, 255), (0, 256)] {
        let data = pattern(ne);
        let mut rig = Rig::new();
        let step = rig.header([0x00, 0xB0, 0x00, 0x00, p3], Transfer::Outgoing);
        assert_eq!(rig.command_apdu(step), [0x00, 0xB0, 0x00, 0x00, p3]);
        assert_eq!(rig.respond(&data, 0x9000), outgoing(0xB0, &data, 0x9000));
    }
}

#[test]
fn case_2_with_fewer_bytes_is_6cxx_and_the_reissue_does_not_run_again() {
    let data = pattern(100);
    let mut rig = Rig::new();
    rig.header([0x00, 0xB0, 0x00, 0x00, 0], Transfer::Outgoing);
    assert_eq!(rig.respond(&data, 0x9000), [0x6C, 100]);
    // `fetch` expects a Send at the fifth byte: no Header and no Command.
    assert_eq!(
        rig.fetch([0x00, 0xB0, 0x00, 0x00, 100]),
        outgoing(0xB0, &data, 0x9000)
    );
    assert_eq!(rig.card.held_len(), 0);
}

#[test]
fn case_2_with_more_than_ne_bytes_sends_ne_and_61xx() {
    let data = pattern(20);
    let mut rig = Rig::new();
    rig.header([0x00, 0xB0, 0x00, 0x00, 8], Transfer::Outgoing);
    assert_eq!(
        rig.respond(&data, 0x9000),
        outgoing(0xB0, &data[..8], 0x610C)
    );
    assert_eq!(
        rig.fetch(get_response(0x00, 12)),
        outgoing(0xC0, &data[8..], 0x9000)
    );
    // ISO/IEC 7816-3:2006 Table 14, '61XY', case 2: the card is ready for P3 = min(Nx, Ne), here min(12, 8).
    let mut rig = Rig::new();
    rig.header([0x00, 0xB0, 0x00, 0x00, 8], Transfer::Outgoing);
    rig.respond(&data, 0x9000);
    assert_eq!(
        rig.fetch(get_response(0x00, 8)),
        outgoing(0xC0, &data[8..16], 0x6104)
    );
    assert_eq!(
        rig.fetch(get_response(0x00, 4)),
        outgoing(0xC0, &data[16..], 0x9000)
    );
}

#[test]
fn a_status_alone_ends_case_2_as_it_is() {
    let mut rig = Rig::new();
    rig.header([0x00, 0xB0, 0x00, 0x00, 8], Transfer::Outgoing);
    assert_eq!(rig.respond(&[], 0x6700), [0x67, 0x00]);
}

#[test]
fn another_command_drops_the_held_data() {
    let data = pattern(16);
    let mut rig = Rig::new();
    rig.case_4(&data, 0x9000);
    let header = [0x00, 0x20, 0x00, 0x80, 0];
    assert_eq!(rig.chars(&header), CardStep::Header(header));
    assert_eq!(rig.card.held_len(), 0);
    // A different header does not fetch what a 6Cxx held either.
    let mut rig = Rig::new();
    rig.header([0x00, 0xB0, 0x00, 0x00, 0], Transfer::Outgoing);
    rig.respond(&data, 0x9000);
    let other = [0x00, 0xB0, 0x00, 0x01, 16];
    assert_eq!(rig.chars(&other), CardStep::Header(other));
    assert_eq!(rig.card.held_len(), 0);
}

/// ISO/IEC 7816-3:2006 §12.2.3 case 2S.3: "the same command TPDU with P3 = SW2", and nothing else.
#[test]
fn only_the_same_header_with_p3_sw2_is_a_reissue() {
    let value = pattern(100);
    for other in [
        [0x00, 0xCB, 0x3F, 0xFF, 5],
        [0x00, 0xCB, 0x3F, 0xFF, 101],
        [0x00, 0xCB, 0x3F, 0xFF, 0],
    ] {
        let mut rig = Rig::new();
        rig.header([0x00, 0xCB, 0x3F, 0xFF, 0], Transfer::Outgoing);
        assert_eq!(rig.respond(&value, 0x9000), [0x6C, 100]);
        assert_eq!(rig.chars(&other), CardStep::Header(other), "{other:02X?}");
        assert_eq!(rig.card.held_len(), 0);
    }
}

#[test]
fn after_a_drop_get_response_does_not_reach_the_application_until_a_command_has() {
    let data = pattern(16);
    let refused = [0x69, 0x85];
    let drops: [&[u8; 5]; 5] = [
        &[0xFF, 0x20, 0, 0, 0],
        &[0x00, 0x60, 0, 0, 0],
        &[0x00, 0xEE, 0, 0, 0],
        &[0x01, 0xC0, 0, 0, 16],
        &[0x10, 0xC0, 0, 0, 16],
    ];
    for drop in drops {
        let mut rig = Rig::new();
        rig.case_4(&data, 0x6110);
        match rig.chars(drop) {
            CardStep::Header(_) => {
                let step = rig.step(CardEvent::Refuse(StatusWord(0x6D00))).unwrap();
                rig.sent(step);
            }
            step => {
                rig.sent(step);
            }
        }
        // `fetch` expects a Send: no Command reaches the application. It stays so.
        for _ in 0..2 {
            assert_eq!(rig.fetch(get_response(0x00, 16)), refused, "{drop:02X?}");
        }
        // A command the application gets ends it: here one without data, then one with.
        for p3 in [0, 1] {
            let step = rig.header([0x00, 0x20, 0, 0x80, p3], Transfer::Incoming);
            if p3 == 1 {
                rig.sent(step);
                rig.chars(&[0]);
            }
            rig.respond(&[], 0x9000);
            let again = get_response(0x00, 16);
            let step = rig.chars(&again);
            assert_eq!(rig.command_apdu(step), again);
            rig.respond(&[], 0x6985);
            // Drop again for the second round.
            rig.case_4(&data, 0x9000);
            assert_eq!(rig.fetch([0xFF, 0, 0, 0, 0]), [0x6E, 0x00]);
            assert_eq!(rig.fetch(get_response(0x00, 16)), refused);
        }
    }
}

/// A reset forgets a drop, even in the middle of the data of the next command.
#[test]
fn reset_forgets_a_drop() {
    let mut rig = Rig::new();
    rig.case_4(&[1, 2], 0x9000);
    let step = rig.header([0x00, 0x20, 0, 0x80, 1], Transfer::Incoming);
    rig.sent(step);
    rig.card.reset();
    let step = rig.chars(&get_response(0x00, 2));
    assert_eq!(rig.command_apdu(step), get_response(0x00, 2));
}

/// GET RESPONSE has the CLA of its command (ISO/IEC 7816-4:2005 §5.1.3): a driver told to use a fixed class
/// after a command with another one gets nothing, and the application's GET RESPONSE is not run either.
#[test]
fn a_fixed_get_response_class_other_than_the_commands_fetches_nothing() {
    let data = pattern(3);
    for (get_response_cla, want) in [
        (GetResponseCla::FollowCommand, (data.clone(), 0x9000)),
        (GetResponseCla::Fixed(0x00), (vec![], 0x6985)),
    ] {
        let options = T0Options::DEFAULT.with_policy(Policy {
            get_response_cla,
            ..Policy::DEFAULT
        });
        let mut rig = Rig::new();
        let mut calls = 0;
        let got = through_the_driver(
            &mut rig,
            Command::new(0x0C, 0xCB, 0x3F, 0xFF)
                .with_data(&[1])
                .with_le(256),
            options,
            Transfer::IncomingThenOutgoing,
            &mut |_| {
                calls += 1;
                apdu(&data, 0x9000)
            },
        );
        assert_eq!((got, calls), (want, 1));
    }
}

#[test]
fn a_get_response_with_p1_p2_is_6a86_and_the_data_stays() {
    let data = pattern(16);
    for header in [[0x00, 0xC0, 1, 0, 16], [0x00, 0xC0, 0, 1, 16]] {
        let mut rig = Rig::new();
        rig.case_4(&data, 0x9000);
        assert_eq!(rig.fetch(header), [0x6A, 0x86]);
        assert_eq!(
            rig.fetch(get_response(0x00, 16)),
            outgoing(0xC0, &data, 0x9000)
        );
    }
}

#[test]
fn get_response_keeps_the_class_of_its_command() {
    let data = pattern(3);
    let mut rig = Rig::new();
    let step = rig.header([0x01, 0xCB, 0x3F, 0xFF, 1], Transfer::IncomingThenOutgoing);
    rig.sent(step);
    rig.chars(&[0]);
    rig.respond(&data, 0x9000);
    assert_eq!(
        rig.fetch(get_response(0x01, 3)),
        outgoing(0xC0, &data, 0x9000)
    );
}

#[test]
fn cla_ff_and_ins_6x_9x_get_a_status_and_no_ack() {
    for (header, sw) in [
        ([0xFF, 0x20, 0, 0, 1], [0x6E, 0x00]),
        ([0x00, 0x60, 0, 0, 1], [0x6D, 0x00]),
        ([0x00, 0x9A, 0, 0, 1], [0x6D, 0x00]),
    ] {
        let mut rig = Rig::new();
        rig.case_4(&[1], 0x9000);
        assert_eq!(rig.fetch(header), sw);
        assert_eq!(rig.card.held_len(), 0);
        // And the card waits for the next header.
        let next = [0x00, 0x20, 0, 0x80, 0];
        assert_eq!(rig.chars(&next), CardStep::Header(next));
    }
}

#[test]
fn the_application_may_refuse_a_header() {
    let mut rig = Rig::new();
    let header = [0x00, 0xEE, 0, 0, 4];
    assert_eq!(rig.chars(&header), CardStep::Header(header));
    let step = rig.step(CardEvent::Refuse(StatusWord(0x6D00))).unwrap();
    assert_eq!(rig.sent(step), [0x6D, 0x00]);
    assert_eq!(rig.chars(&header), CardStep::Header(header));
}

#[test]
fn null_is_sent_while_the_card_has_the_turn_and_only_then() {
    let mut rig = Rig::new();
    assert_eq!(rig.step(CardEvent::Null), Err(CardError::NoCommand));
    let header = [0x00, 0x20, 0, 0x80, 1];
    rig.chars(&header);
    let step = rig.step(CardEvent::Null).unwrap();
    assert_eq!(rig.sent(step), [0x60]);
    let step = rig.step(CardEvent::Transfer(Transfer::Incoming)).unwrap();
    rig.sent(step);
    assert_eq!(rig.step(CardEvent::Null), Err(CardError::NoCommand));
    rig.chars(&[7]);
    let step = rig.step(CardEvent::Null).unwrap();
    assert_eq!(rig.sent(step), [0x60]);
    assert_eq!(rig.respond(&[], 0x9000), [0x90, 0x00]);
}

#[test]
fn a_refused_event_changes_nothing() {
    let mut rig = Rig::new();
    assert_eq!(rig.step(CardEvent::Respond), Err(CardError::NoCommand));
    assert_eq!(
        rig.step(CardEvent::Transfer(Transfer::Incoming)),
        Err(CardError::NoHeader)
    );
    assert_eq!(
        rig.step(CardEvent::Refuse(StatusWord(0x6D00))),
        Err(CardError::NoHeader)
    );
    let header = [0x00, 0x20, 0, 0x80, 2];
    rig.chars(&header);
    assert_eq!(
        rig.step(CardEvent::Character(1)),
        Err(CardError::UnexpectedCharacter(1))
    );
    for sw in [0x6000, 0x5000, 0x0090] {
        assert_eq!(
            rig.step(CardEvent::Refuse(StatusWord(sw))),
            Err(CardError::InvalidStatus(StatusWord(sw)))
        );
    }
    // Too small a command buffer, then too small a tx buffer, then both as they should be.
    let mut short = [0; 6];
    assert_eq!(
        rig.card.step(
            CardEvent::Transfer(Transfer::Incoming),
            &[],
            &mut rig.tx,
            &mut short
        ),
        Err(CardError::CommandBufferTooSmall {
            needed: 7,
            available: 6
        })
    );
    assert_eq!(
        rig.card.step(
            CardEvent::Transfer(Transfer::Incoming),
            &[],
            &mut [],
            &mut rig.command
        ),
        Err(CardError::TxBufferTooSmall {
            needed: 1,
            available: 0
        })
    );
}

#[test]
fn a_refused_response_changes_nothing() {
    let mut rig = Rig::new();
    let step = rig.header([0x00, 0x20, 0, 0x80, 2], Transfer::Incoming);
    assert_eq!(rig.sent(step), [0x20]);
    rig.chars(&[1, 2]);
    rig.response = vec![0x90];
    assert_eq!(
        rig.step(CardEvent::Respond),
        Err(CardError::ResponseTooShort(1))
    );
    rig.response = vec![1, 0x60, 0x00];
    assert_eq!(
        rig.step(CardEvent::Respond),
        Err(CardError::InvalidStatus(StatusWord(0x6000)))
    );
    rig.response = apdu(&[5, 6], 0x9000);
    assert_eq!(
        rig.card.step(
            CardEvent::Respond,
            &rig.response,
            &mut [0],
            &mut rig.command
        ),
        Err(CardError::TxBufferTooSmall {
            needed: 2,
            available: 1
        })
    );
    assert_eq!(rig.card.held_len(), 0);
    let step = rig.step(CardEvent::Respond).unwrap();
    assert_eq!(rig.sent(step), [0x61, 2]);
    // Held data: another response slice, and a tx too small for it.
    let fetch = get_response(0x00, 2);
    for &b in &fetch[..4] {
        rig.step(CardEvent::Character(b)).unwrap();
    }
    assert_eq!(
        rig.card.step(
            CardEvent::Character(2),
            &[0x90, 0x00],
            &mut rig.tx,
            &mut rig.command
        ),
        Err(CardError::ResponseChanged)
    );
    assert_eq!(
        rig.card.step(
            CardEvent::Character(2),
            &rig.response,
            &mut [0; 4],
            &mut rig.command
        ),
        Err(CardError::TxBufferTooSmall {
            needed: 5,
            available: 4
        })
    );
    let step = rig.step(CardEvent::Character(2)).unwrap();
    assert_eq!(rig.sent(step), outgoing(0xC0, &[5, 6], 0x9000));
}

#[test]
fn a_get_response_for_the_application_needs_room_before_anything_changes() {
    let mut rig = Rig::new();
    let header = get_response(0x00, 16);
    for &b in &header[..4] {
        rig.step(CardEvent::Character(b)).unwrap();
    }
    assert_eq!(
        rig.card
            .step(CardEvent::Character(16), &[], &mut rig.tx, &mut [0; 4]),
        Err(CardError::CommandBufferTooSmall {
            needed: 5,
            available: 4
        })
    );
    let step = rig.step(CardEvent::Character(16)).unwrap();
    assert_eq!(rig.command_apdu(step), header);
}

#[test]
fn a_reset_drops_the_header_and_the_held_data() {
    let mut rig = Rig::new();
    rig.case_4(&[1, 2], 0x9000);
    rig.chars(&[0x00, 0xC0]);
    rig.card.reset();
    assert_eq!(rig.card.held_len(), 0);
    let header = [0x00, 0x20, 0, 0x80, 0];
    assert_eq!(rig.chars(&header), CardStep::Header(header));
}

// ---- against the interface-device side --------------------------------------------------------

/// Runs one command APDU through `T0Driver` against the card. `app` answers a command APDU; the card's
/// application takes every command to carry data in, and data out when `outgoing` says so.
fn through_the_driver(
    rig: &mut Rig,
    command: Command<'_>,
    options: T0Options,
    transfer: Transfer,
    app: &mut dyn FnMut(&[u8]) -> Vec<u8>,
) -> (Vec<u8>, u16) {
    let mut scratch = [0; 2048];
    let mut driver = T0Driver::new(command, options, &mut scratch).unwrap();
    let mut tx = [0; 261];
    let mut out = [0; 2048];
    let mut queue = VecDeque::new();
    let mut step = driver.step(Event::Start, &mut tx, &mut out).unwrap();
    for _ in 0..4096 {
        match step {
            Step::Done { data_len, sw } => {
                assert!(queue.is_empty(), "the card sent more than was read");
                return (out[..data_len].to_vec(), sw.0);
            }
            Step::Send { len } => {
                for &b in &tx[..len] {
                    let mut got = rig.step(CardEvent::Character(b)).unwrap();
                    loop {
                        got = match got {
                            CardStep::Receive => break,
                            CardStep::Header(_) => rig.step(CardEvent::Transfer(transfer)).unwrap(),
                            CardStep::Command { len } => {
                                rig.response = app(&rig.command[..len]);
                                rig.step(CardEvent::Respond).unwrap()
                            }
                            CardStep::Send { len } => {
                                queue.extend(rig.tx[..len].iter().copied());
                                break;
                            }
                        };
                    }
                }
            }
            Step::Receive => {}
        }
        let c = queue.pop_front().expect("the card is silent");
        step = driver.step(Event::Character(c), &mut tx, &mut out).unwrap();
    }
    panic!("the exchange did not end");
}

#[test]
fn every_short_case_goes_through_the_driver() {
    let cla_ins = (0x00, 0xCB);
    let data = pattern(255);
    for get_response_le in [GetResponseLe::Sw2, GetResponseLe::MinNeNx] {
        let options = T0Options::DEFAULT.with_get_response_le(get_response_le);
        let mut rig = Rig::new();
        let base = Command::new(cla_ins.0, cla_ins.1, 0x3F, 0xFF);

        // Case 1.
        let mut seen = Vec::new();
        let got = through_the_driver(&mut rig, base, options, Transfer::Incoming, &mut |c| {
            seen = c.to_vec();
            apdu(&[], 0x9000)
        });
        assert_eq!(
            (got, seen),
            ((vec![], 0x9000), vec![0x00, 0xCB, 0x3F, 0xFF])
        );

        // Case 3S.
        let got = through_the_driver(
            &mut rig,
            base.with_data(&data),
            options,
            Transfer::Incoming,
            &mut |c| {
                assert_eq!(c.len(), 5 + 255);
                apdu(&[], 0x6A80)
            },
        );
        assert_eq!(got, (vec![], 0x6A80));

        // Case 2S, the application holding exactly Ne and fewer.
        for (ne, len) in [(1, 1), (16, 16), (256, 256), (256, 40), (100, 40)] {
            let value = pattern(len);
            let mut runs = 0;
            let got = through_the_driver(
                &mut rig,
                base.with_le(ne),
                options,
                Transfer::Outgoing,
                &mut |_| {
                    runs += 1;
                    apdu(&value, 0x9000)
                },
            );
            assert_eq!((got, runs), ((value.clone(), 0x9000), 1), "{ne} {len}");
        }

        // Case 4S, responses up to several GET RESPONSE long.
        for len in [0, 1, 16, 255, 256, 257, 600] {
            let value = pattern(len);
            let mut runs = 0;
            let got = through_the_driver(
                &mut rig,
                base.with_data(&data).with_le(256),
                options,
                Transfer::IncomingThenOutgoing,
                &mut |c| {
                    runs += 1;
                    assert_eq!(c.len(), 5 + 255 + 1);
                    apdu(&value, 0x9000)
                },
            );
            // MinNeNx stops at Ne: 256 bytes, the rest announced.
            let (want, sw) = if get_response_le == GetResponseLe::MinNeNx && len > 256 {
                (
                    value[..256].to_vec(),
                    if len == 257 { 0x6101 } else { 0x6100 },
                )
            } else {
                (value.clone(), 0x9000)
            };
            let sw = if len == 600 && get_response_le == GetResponseLe::MinNeNx {
                0x6100
            } else {
                sw
            };
            assert_eq!((got, runs), ((want, sw), 1), "{len}");
        }

        // Case 4S with a smaller Ne than the data.
        let value = pattern(64);
        let got = through_the_driver(
            &mut rig,
            base.with_data(&[1]).with_le(16),
            options,
            Transfer::IncomingThenOutgoing,
            &mut |_| apdu(&value, 0x9000),
        );
        let want = match get_response_le {
            GetResponseLe::Sw2 => (value.clone(), 0x9000),
            GetResponseLe::MinNeNx => (value[..16].to_vec(), 0x6130),
        };
        assert_eq!(got, want);
    }
}

/// The application divides a long response itself: its own `61xx` and the GET RESPONSE that follows.
#[test]
fn an_applications_own_chain_goes_through_the_driver() {
    let value = pattern(600);
    let mut rig = Rig::new();
    let mut calls = 0;
    let got = through_the_driver(
        &mut rig,
        Command::new(0x00, 0xCB, 0x3F, 0xFF)
            .with_data(&[1])
            .with_le(256),
        T0Options::DEFAULT,
        Transfer::IncomingThenOutgoing,
        &mut |c| {
            calls += 1;
            match calls {
                1 => apdu(&value[..256], 0x6100),
                2 => {
                    assert_eq!(c, [0x00, 0xC0, 0, 0, 0]);
                    apdu(&value[256..512], 0x6158)
                }
                _ => {
                    assert_eq!(c, [0x00, 0xC0, 0, 0, 0x58]);
                    apdu(&value[512..], 0x9000)
                }
            }
        },
    );
    assert_eq!((got, calls), ((value, 0x9000), 3));
}

// ---- ENVELOPE ---------------------------------------------------------------------------------

/// The extended form of `00 DB 3F FF` with `nc` data bytes and, if asked, an Le. CONSTRUCTED.
fn extended(nc: usize, le: Option<[u8; 2]>) -> Vec<u8> {
    let mut v = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00];
    v.extend(u16::try_from(nc).unwrap().to_be_bytes());
    v.extend(pattern(nc));
    v.extend(le.iter().flatten());
    v
}

/// A card with room for long commands.
struct LongRig {
    card: T0Card,
    tx: [u8; TX_LEN],
    command: Vec<u8>,
}

impl LongRig {
    fn new(room: usize) -> Self {
        Self {
            card: T0Card::new(),
            tx: [0; TX_LEN],
            command: vec![0xEE; room],
        }
    }

    fn step(&mut self, event: CardEvent) -> CardStep {
        self.card
            .step(event, &[0x90, 0x00], &mut self.tx, &mut self.command)
            .unwrap()
    }

    fn feed(&mut self, bytes: &[u8]) -> CardStep {
        let (last, first) = bytes.split_last().unwrap();
        for &b in first {
            assert_eq!(self.step(CardEvent::Character(b)), CardStep::Receive);
        }
        self.step(CardEvent::Character(*last))
    }

    fn sent(&self, step: CardStep) -> Vec<u8> {
        let CardStep::Send { len } = step else {
            panic!("{step:?}");
        };
        self.tx[..len].to_vec()
    }

    /// One ENVELOPE TPDU: the header, the ACK, the data; the step after the last byte.
    fn envelope(&mut self, cla: u8, data: &[u8]) -> CardStep {
        let p3 = u8::try_from(data.len()).unwrap();
        let ack = self.feed(&[cla, 0xC2, 0, 0, p3]);
        assert_eq!(self.sent(ack), [0xC2]);
        self.feed(data)
    }

    /// The ENVELOPE is answered with a status at once, or after its data.
    fn status(&mut self, step: CardStep) -> u16 {
        let sent = self.sent(step);
        u16::from_be_bytes(sent.try_into().unwrap())
    }

    /// Nothing is left of an earlier string: a new one is taken from its first byte.
    fn assert_takes_a_new_string(&mut self) {
        let step = self.envelope(0x00, &extended(2, None));
        assert_eq!(step, CardStep::Header([0x00, 0xDB, 0x3F, 0xFF, 0]));
        self.step(CardEvent::Refuse(StatusWord(0x6D00)));
    }

    /// The next header is a plain command again.
    fn assert_idle(&mut self) {
        let header = [0x00, 0x20, 0, 0x80, 0];
        assert_eq!(self.feed(&header), CardStep::Header(header));
        self.step(CardEvent::Refuse(StatusWord(0x6D00)));
    }
}

#[test]
fn an_envelope_string_is_collected_and_the_command_in_it_is_handed_over() {
    // Segment lengths down to one byte, so the Lc itself arrives in pieces.
    for (nc, segment) in [
        (1, 1),
        (248, 255),
        (256, 255),
        (300, 100),
        (503, 255),
        (600, 7),
    ] {
        let string = extended(nc, None);
        let mut rig = LongRig::new(nc + 9);
        let segments: Vec<&[u8]> = string.chunks(segment).collect();
        let (last, first) = segments.split_last().unwrap();
        for s in first {
            let step = rig.envelope(0x00, s);
            assert_eq!(rig.status(step), 0x9000, "{nc} {segment}");
        }
        assert_eq!(
            rig.envelope(0x00, last),
            CardStep::Header([0x00, 0xDB, 0x3F, 0xFF, 0x00])
        );
        assert_eq!(
            rig.step(CardEvent::Transfer(Transfer::Incoming)),
            CardStep::Command { len: nc + 7 }
        );
        assert_eq!(rig.command[..nc + 7], string[..]);
    }
}

/// Without an Le in the string the card supplies `0000` when the application returns data; with one, the string is
/// the command and nothing is asked.
#[test]
fn the_le_of_an_enveloped_command_is_the_strings_or_the_cards() {
    for transfer in [Transfer::IncomingThenOutgoing, Transfer::Outgoing] {
        let mut rig = LongRig::new(309);
        let string = extended(300, None);
        rig.envelope(0x00, &string[..255]);
        rig.envelope(0x00, &string[255..]);
        assert_eq!(
            rig.step(CardEvent::Transfer(transfer)),
            CardStep::Command { len: 309 }
        );
        assert_eq!(rig.command[..307], string[..]);
        assert_eq!(rig.command[307..], [0, 0]);
    }
    // The Le in the same segment, split off whole, and split in the middle.
    for cut in [255, 307, 308] {
        let string = extended(300, Some([0x01, 0x00]));
        let mut rig = LongRig::new(309);
        let first = rig.envelope(0x00, &string[..cut.min(255)]);
        assert_eq!(rig.status(first), 0x9000);
        let mut rest = &string[cut.min(255)..];
        if cut == 308 {
            let step = rig.envelope(0x00, &rest[..cut - 255]);
            assert_eq!(rig.status(step), 0x9000);
            rest = &rest[cut - 255..];
            assert_eq!(rest.len(), 1);
        }
        assert_eq!(
            rig.envelope(0x00, rest),
            CardStep::Command { len: 309 },
            "{cut}"
        );
        assert_eq!(rig.command[..], string[..]);
    }
}

/// The response of an enveloped case 4 command: `61xx`, GET RESPONSE with the ENVELOPE's CLA; `9000` without data
/// still takes a GET RESPONSE (ISO/IEC 7816-3:2006 §12.2.8 case 4E.1 b).
#[test]
fn the_response_of_an_enveloped_command_waits_for_get_response() {
    let value = pattern(20);
    for data in [&value[..], &[]] {
        let mut rig = LongRig::new(309);
        let string = extended(300, None);
        rig.envelope(0x01, &string[..255]);
        rig.envelope(0x01, &string[255..]);
        rig.step(CardEvent::Transfer(Transfer::IncomingThenOutgoing));
        let response = apdu(data, 0x9000);
        let step = rig
            .card
            .step(CardEvent::Respond, &response, &mut rig.tx, &mut rig.command)
            .unwrap();
        let status = rig.sent(step);
        let want: &[u8] = if data.is_empty() {
            &[0x90, 0x00]
        } else {
            &[0x61, 20]
        };
        assert_eq!(status, want);
        let header = get_response(0x01, 20);
        let mut step = CardStep::Receive;
        for b in header {
            step = rig
                .card
                .step(CardEvent::Character(b), &response, &mut rig.tx, &mut [])
                .unwrap();
        }
        let got = rig.sent(step);
        if data.is_empty() {
            assert_eq!(got, [0x90, 0x00]);
        } else {
            assert_eq!(got, outgoing(0xC0, data, 0x9000));
        }
    }
}

#[test]
fn an_envelope_that_cannot_be_a_command_is_refused_and_forgotten() {
    let string = extended(300, None);
    // A short form string, an Lc of 0, and more bytes than 9 + Nc.
    let mut short = string.clone();
    short[4] = 1;
    let mut zero = string.clone();
    zero[5..7].copy_from_slice(&[0, 0]);
    let mut long = extended(2, Some([0, 0]));
    long.push(0);
    for bad in [&short[..5], &zero[..7], &long[..]] {
        let mut rig = LongRig::new(1024);
        let step = rig.envelope(0x00, bad);
        assert_eq!(rig.status(step), 0x6700, "{bad:02X?}");
        rig.assert_idle();
    }
    // P1 P2, and an empty data field: before the string is whole, and with none begun.
    for (header, sw) in [
        ([0x00, 0xC2, 1, 0, 45], 0x6A86),
        ([0x00, 0xC2, 0, 1, 45], 0x6A86),
        ([0x00, 0xC2, 0, 0, 0], 0x6700),
        ([0x01, 0xC2, 0, 0, 52], 0x6985),
    ] {
        let mut rig = LongRig::new(1024);
        rig.envelope(0x00, &string[..255]);
        let step = rig.feed(&header);
        assert_eq!(rig.status(step), sw, "{header:02X?}");
        rig.assert_takes_a_new_string();
    }
    let mut rig = LongRig::new(1024);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 0]);
    assert_eq!(rig.status(step), 0x6700);
}

/// Overflow is the host's doing and gets a status: at the Lc when `9 + Nc` cannot fit, before the ACK when the
/// segment itself cannot.
#[test]
fn an_envelope_that_does_not_fit_the_command_buffer_gets_6700() {
    let string = extended(300, None);
    let mut rig = LongRig::new(308);
    let step = rig.envelope(0x00, &string[..255]);
    assert_eq!(rig.status(step), 0x6700);
    rig.assert_idle();
    let mut rig = LongRig::new(254);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 255]);
    assert_eq!(rig.status(step), 0x6700);
    rig.assert_idle();
    // A second segment past the buffer, the Lc not yet seen.
    let mut rig = LongRig::new(10);
    let step = rig.envelope(0x00, &string[..4]);
    assert_eq!(rig.status(step), 0x9000);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 7]);
    assert_eq!(rig.status(step), 0x6700);
    // And the longest the buffer takes is taken.
    let mut rig = LongRig::new(309);
    let step = rig.envelope(0x00, &string[..255]);
    assert_eq!(rig.status(step), 0x9000);
}

/// Another header in the middle is a new command; nothing of the string survives it, and GET RESPONSE does not
/// reach the application.
#[test]
fn another_header_breaks_an_envelope_string_off() {
    let string = extended(300, None);
    for header in [[0x00, 0x20, 0, 0x80, 0], [0x00, 0xC3, 0, 0, 0]] {
        let mut rig = LongRig::new(1024);
        rig.envelope(0x00, &string[..255]);
        assert_eq!(rig.feed(&header), CardStep::Header(header));
        rig.step(CardEvent::Refuse(StatusWord(0x6D00)));
        // The rest is taken as a string of its own, and its 5th byte is no `00`.
        let step = rig.envelope(0x00, &string[255..]);
        assert_eq!(rig.status(step), 0x6700);
    }
    // A command the application takes, not only one it refuses.
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    rig.feed(&[0x00, 0x20, 0, 0x80, 0]);
    assert_eq!(
        rig.step(CardEvent::Transfer(Transfer::Incoming)),
        CardStep::Command { len: 4 }
    );
    // With response data, so that no status alone ends it.
    rig.card
        .step(
            CardEvent::Respond,
            &[1, 0x90, 0x00],
            &mut rig.tx,
            &mut rig.command,
        )
        .unwrap();
    rig.assert_takes_a_new_string();
    for header in [
        get_response(0x00, 0),
        [0xFF, 0, 0, 0, 0],
        [0x00, 0x60, 0, 0, 0],
    ] {
        let mut rig = LongRig::new(1024);
        rig.envelope(0x00, &string[..255]);
        let step = rig.feed(&header);
        rig.sent(step);
        let step = rig.feed(&get_response(0x00, 0));
        assert_eq!(rig.status(step), 0x6985, "{header:02X?}");
    }
    // A reset forgets the string too.
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    rig.card.reset();
    let step = rig.envelope(0x00, &string[..255]);
    assert_eq!(rig.status(step), 0x9000);
}

#[test]
fn the_first_envelope_drops_held_data_and_the_command_ends_the_refusal() {
    let string = extended(300, None);
    let mut rig = LongRig::new(1024);
    let step = rig.feed(&[0x00, 0xCB, 0x3F, 0xFF, 0]);
    assert_eq!(step, CardStep::Header([0x00, 0xCB, 0x3F, 0xFF, 0]));
    rig.step(CardEvent::Transfer(Transfer::Outgoing));
    let step = rig
        .card
        .step(CardEvent::Respond, &[1, 0x90, 0x00], &mut rig.tx, &mut [])
        .unwrap();
    assert_eq!(rig.sent(step), [0x6C, 1]);
    rig.envelope(0x00, &string[..255]);
    assert_eq!(rig.card.held_len(), 0);
    // Refused: the application has had no command since.
    let step = rig.feed(&[0xFF, 0, 0, 0, 0]);
    rig.sent(step);
    let step = rig.feed(&get_response(0x00, 0));
    assert_eq!(rig.status(step), 0x6985);
    rig.envelope(0x00, &string[..255]);
    rig.envelope(0x00, &string[255..]);
    rig.step(CardEvent::Transfer(Transfer::Incoming));
    rig.step(CardEvent::Respond);
    let again = get_response(0x00, 4);
    assert_eq!(rig.feed(&again), CardStep::Command { len: 5 });
}

#[test]
fn an_enveloped_command_takes_null_and_refuse_and_errors_change_nothing() {
    let string = extended(300, None);
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    let ack = rig.feed(&[0x00, 0xC2, 0, 0, 52]);
    rig.sent(ack);
    for &b in &string[255..306] {
        rig.step(CardEvent::Character(b));
    }
    // A shorter buffer than before, then no room for the status or the ACK.
    let last = CardEvent::Character(string[306]);
    assert_eq!(
        rig.card.step(last, &[], &mut rig.tx, &mut [0; 306]),
        Err(CardError::CommandBufferTooSmall {
            needed: 307,
            available: 306
        })
    );
    assert_eq!(
        rig.step(last),
        CardStep::Header([0x00, 0xDB, 0x3F, 0xFF, 0])
    );
    assert_eq!(
        rig.card
            .step(CardEvent::Character(0), &[], &mut rig.tx, &mut rig.command),
        Err(CardError::UnexpectedCharacter(0))
    );
    assert_eq!(rig.step(CardEvent::Null), CardStep::Send { len: 1 });
    assert_eq!(
        rig.card.step(
            CardEvent::Transfer(Transfer::IncomingThenOutgoing),
            &[],
            &mut rig.tx,
            &mut [0; 308]
        ),
        Err(CardError::CommandBufferTooSmall {
            needed: 309,
            available: 308
        })
    );
    let step = rig.step(CardEvent::Refuse(StatusWord(0x6D00)));
    assert_eq!(rig.status(step), 0x6D00);
    rig.assert_idle();
    for &b in &[0x00, 0xC2, 0, 0] {
        rig.step(CardEvent::Character(b));
    }
    assert_eq!(
        rig.card
            .step(CardEvent::Character(9), &[], &mut [], &mut rig.command),
        Err(CardError::TxBufferTooSmall {
            needed: 1,
            available: 0
        })
    );
    let step = rig.step(CardEvent::Character(9));
    assert_eq!(rig.sent(step), [0xC2]);
}

/// ENVELOPE `C3` carries a BER-TLV data object (ISO/IEC 7816-4:2005 §7.6.2): the application's.
#[test]
fn an_envelope_c3_reaches_the_application_as_any_command() {
    let mut rig = Rig::new();
    let step = rig.header([0x00, 0xC3, 0, 0, 2], Transfer::Incoming);
    assert_eq!(rig.sent(step), [0xC3]);
    let step = rig.chars(&[0x53, 0x00]);
    assert_eq!(rig.command_apdu(step), [0x00, 0xC3, 0, 0, 2, 0x53, 0x00]);
}

/// The driver's ENVELOPEs against the card: cases 3E.2 and 4E.2, with both GET RESPONSE rules.
#[test]
fn extended_commands_go_through_the_driver_by_envelope() {
    for get_response_le in [GetResponseLe::Sw2, GetResponseLe::MinNeNx] {
        let options = T0Options::DEFAULT.with_get_response_le(get_response_le);
        let mut rig = Rig::new();
        rig.command = vec![0; 2048];
        let base = Command::new(0x00, 0xCB, 0x3F, 0xFF);
        for nc in [256, 503, 508, 510, 1000] {
            let data = pattern(nc);
            let mut want = vec![0x00, 0xCB, 0x3F, 0xFF, 0x00];
            want.extend(u16::try_from(nc).unwrap().to_be_bytes());
            want.extend(&data);

            let mut runs = 0;
            let got = through_the_driver(
                &mut rig,
                base.with_data(&data),
                options,
                Transfer::Incoming,
                &mut |c| {
                    runs += 1;
                    assert_eq!(c, want);
                    apdu(&[], 0x6A80)
                },
            );
            assert_eq!((got, runs), ((vec![], 0x6A80), 1), "{nc}");

            want.extend([0, 0]);
            for len in [0, 1, 256, 600] {
                let value = pattern(len);
                let mut runs = 0;
                let got = through_the_driver(
                    &mut rig,
                    base.with_data(&data).with_le(65_536),
                    options,
                    Transfer::IncomingThenOutgoing,
                    &mut |c| {
                        runs += 1;
                        assert_eq!(c, want);
                        apdu(&value, 0x9000)
                    },
                );
                assert_eq!((got, runs), ((value.clone(), 0x9000), 1), "{nc} {len}");
            }
        }
    }
}

/// `exchange` with `Oversize::Envelope` builds its own ENVELOPE APDUs, the Le inside the string; the driver
/// carries each, and the card takes the Le from the string.
#[test]
fn an_envelope_apdu_with_the_le_in_its_string_goes_through_the_driver() {
    let string = {
        let mut v = extended(300, Some([0x01, 0x00]));
        v[1] = 0xCB;
        v
    };
    let mut rig = Rig::new();
    rig.command = vec![0; 1024];
    let mut never = |c: &[u8]| -> Vec<u8> { panic!("{c:02X?}") };
    let got = through_the_driver(
        &mut rig,
        Command::new(0x00, 0xC2, 0, 0).with_data(&string[..255]),
        T0Options::DEFAULT,
        Transfer::Incoming,
        &mut never,
    );
    assert_eq!(got, (vec![], 0x9000));
    let mut seen = Vec::new();
    let got = through_the_driver(
        &mut rig,
        Command::new(0x00, 0xC2, 0, 0)
            .with_data(&string[255..])
            .with_le(256),
        T0Options::DEFAULT,
        Transfer::Incoming,
        &mut |c| {
            seen = c.to_vec();
            apdu(&[7, 8], 0x9000)
        },
    );
    assert_eq!(got, (vec![7, 8], 0x9000));
    assert_eq!(seen, string);
}

/// `exchange` over a transport that is `T0Driver` against the card.
struct Wire<'r> {
    rig: &'r mut Rig,
    caps: Capabilities,
    app: &'r mut dyn FnMut(&[u8]) -> Vec<u8>,
}

impl Transmit for Wire<'_> {
    type Error = core::convert::Infallible;

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let (apdu, _) = Command::parse(command).unwrap();
        let (mut data, sw) = through_the_driver(
            self.rig,
            apdu,
            T0Options::DEFAULT,
            Transfer::Incoming,
            self.app,
        );
        data.extend(sw.to_be_bytes());
        response[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
}

/// Both hosts of this crate around Nc = 255k - 7, where `7 + Nc` ends a full segment: `T0Driver`, which leaves
/// the Le out of the string, and `exchange` under `Oversize::Envelope`, which puts it in. The application gets the
/// whole command, once.
#[test]
fn both_hosts_at_the_segment_boundary_run_the_command_once_and_whole() {
    for nc in [502, 503, 504, 757, 758, 759] {
        let data = pattern(nc);
        let mut string = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00];
        string.extend(u16::try_from(nc).unwrap().to_be_bytes());
        string.extend(&data);
        let base = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(&data);

        // The driver.
        let mut rig = Rig::new();
        rig.command = vec![0; 1024];
        let mut seen = Vec::new();
        let got = through_the_driver(
            &mut rig,
            base,
            T0Options::DEFAULT,
            Transfer::Incoming,
            &mut |c| {
                seen.push(c.to_vec());
                apdu(&[], 0x9000)
            },
        );
        assert_eq!(got, (vec![], 0x9000), "{nc}");
        assert_eq!(seen, [string.clone()], "{nc}");

        // `exchange`, with no Le, a short one and one that needs the extended form.
        let short = Capabilities::SHORT_APDU;
        for (le, caps) in [
            (None, short),
            (Some(256), short),
            (Some(512), short.with_extended(true)),
        ] {
            let mut command = base;
            command.le = le;
            let mut want = string.clone();
            if let Some(le) = le {
                want.extend(u16::try_from(le).unwrap().to_be_bytes());
            }
            let value: &[u8] = if le.is_some() { &[7, 8] } else { &[] };
            let mut rig = Rig::new();
            rig.command = vec![0; 1024];
            let mut seen = Vec::new();
            let mut app = |c: &[u8]| {
                seen.push(c.to_vec());
                apdu(value, 0x9000)
            };
            let mut wire = Wire {
                rig: &mut rig,
                caps,
                app: &mut app,
            };
            let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 16]);
            let buffers = Buffers {
                command: &mut tx,
                response: &mut rx,
            };
            let policy = Policy::DEFAULT.with_oversize(Oversize::Envelope);
            let r = exchange(&mut wire, &command, &policy, buffers, &mut out).unwrap();
            assert_eq!((r.data, r.status.0), (value, 0x9000), "{nc} {le:?}");
            assert_eq!(seen, [want], "{nc} {le:?}");
        }
    }
}

/// An application that answers an enveloped command `6Cxx` while its Le is not the 4 bytes there are, and the
/// strings it was given. `stubborn` answers `6Cxx` whatever the Le.
fn wants_le_4(seen: &mut Vec<Vec<u8>>, stubborn: bool) -> impl FnMut(&[u8]) -> Vec<u8> {
    move |c: &[u8]| {
        seen.push(c.to_vec());
        if stubborn || !c.ends_with(&[0, 4]) {
            apdu(&[], 0x6C04)
        } else {
            apdu(&[1, 2, 3, 4], 0x9000)
        }
    }
}

/// `exchange` with `Oversize::Envelope` against an application that answers `6Cxx`: the card has forgotten the
/// string by then, so the whole of it goes again with `Le = SW2` (ISO/IEC 7816-4:2005 §5.1.3, "the same
/// command"). Re-sending the last segment alone was read as a new string and answered `9000` for Nc = 503.
#[test]
fn a_6cxx_to_an_enveloped_command_sends_the_whole_string_again() {
    for (nc, le) in [(300, 256), (503, 256), (600, 512)] {
        for (wrong_le, stubborn) in [
            (WrongLe::Resend, false),
            (WrongLe::Resend, true),
            (WrongLe::Report, false),
        ] {
            let data = pattern(nc);
            let command = Command::new(0x00, 0xDB, 0x3F, 0xFF)
                .with_data(&data)
                .with_le(le);
            let string = |le: u32| {
                let mut v = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00];
                v.extend(u16::try_from(nc).unwrap().to_be_bytes());
                v.extend(&data);
                v.extend(u16::try_from(le).unwrap().to_be_bytes());
                v
            };
            let mut rig = Rig::new();
            rig.command = vec![0; 1024];
            let mut seen = Vec::new();
            let mut app = wants_le_4(&mut seen, stubborn);
            let mut wire = Wire {
                rig: &mut rig,
                caps: Capabilities::SHORT_APDU.with_extended(le > 256),
                app: &mut app,
            };
            let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 16]);
            let buffers = Buffers {
                command: &mut tx,
                response: &mut rx,
            };
            let policy = Policy {
                wrong_le,
                ..Policy::DEFAULT.with_oversize(Oversize::Envelope)
            };
            let result = exchange(&mut wire, &command, &policy, buffers, &mut out)
                .map(|r| (r.data.to_vec(), r.status.0));
            drop(app);
            let case = format!("{nc} {wrong_le:?} {stubborn}");
            match (wrong_le, stubborn) {
                (WrongLe::Report, _) => {
                    assert_eq!(result, Ok((vec![], 0x6C04)), "{case}");
                    assert_eq!(seen, [string(le)], "{case}");
                }
                (_, false) => {
                    assert_eq!(result, Ok((vec![1, 2, 3, 4], 0x9000)), "{case}");
                    assert_eq!(seen, [string(le), string(4)], "{case}");
                }
                (_, true) => {
                    assert_eq!(result, Err(Error::RepeatedWrongLe { sw2: 4 }), "{case}");
                    assert_eq!(seen, [string(le), string(4)], "{case}");
                }
            }
        }
    }
}

/// `T0Driver` carries one APDU and sends no ENVELOPE twice: the `6Cxx` is the response (ISO/IEC 7816-3:2006
/// §12.2.8 case 4E.1 a, to which 4E.2 continues).
#[test]
fn the_driver_returns_a_6cxx_to_an_enveloped_command_unsent() {
    for nc in [300, 503] {
        let data = pattern(nc);
        let mut rig = Rig::new();
        rig.command = vec![0; 1024];
        let mut seen = Vec::new();
        let got = through_the_driver(
            &mut rig,
            Command::new(0x00, 0xDB, 0x3F, 0xFF)
                .with_data(&data)
                .with_le(256),
            T0Options::DEFAULT,
            Transfer::IncomingThenOutgoing,
            &mut wants_le_4(&mut seen, false),
        );
        assert_eq!((got, seen.len()), ((vec![], 0x6C04), 1), "{nc}");
    }
}

// ---- after review -----------------------------------------------------------------------------

/// Every command limit from the smallest up: what `exchange` sends by ENVELOPE either reaches the application
/// whole and once, or is refused before anything is sent. With Nc 3, Le 257 and a limit of 11 the last ENVELOPE
/// was cut down to the two Le bytes, and the card ran the command with the Le `0000`.
#[test]
fn a_small_command_limit_sends_the_command_whole_or_not_at_all() {
    let mut enveloped = 0;
    for max_command in 6..=30_usize {
        for nc in 1..=40_usize {
            for le in [None, Some(1), Some(256), Some(257)] {
                let data = pattern(nc);
                let mut command = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(&data);
                command.le = le;
                let extended_form = le.is_some_and(|le| le > 256);
                let whole = if extended_form {
                    7 + nc + 2
                } else {
                    5 + nc + usize::from(le.is_some())
                };
                if whole <= max_command {
                    continue;
                }
                let mut string = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00];
                string.extend(u16::try_from(nc).unwrap().to_be_bytes());
                string.extend(&data);
                if let Some(le) = le {
                    string.extend(u16::try_from(le).unwrap().to_be_bytes());
                }
                let mut rig = Rig::new();
                rig.command = vec![0; 1024];
                let mut seen = Vec::new();
                let mut app = |c: &[u8]| {
                    seen.push(c.to_vec());
                    apdu(&[], 0x9000)
                };
                let mut wire = Wire {
                    rig: &mut rig,
                    caps: Capabilities::SHORT_APDU
                        .with_extended(true)
                        .with_max_command(max_command),
                    app: &mut app,
                };
                let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 16]);
                let buffers = Buffers {
                    command: &mut tx,
                    response: &mut rx,
                };
                let policy = Policy::DEFAULT.with_oversize(Oversize::Envelope);
                let result =
                    exchange(&mut wire, &command, &policy, buffers, &mut out).map(|r| r.status.0);
                let case = format!("limit {max_command} Nc {nc} Le {le:?}");
                match result {
                    Ok(sw) => {
                        assert_eq!(sw, 0x9000, "{case}");
                        assert_eq!(seen, [string], "{case}");
                        enveloped += 1;
                    }
                    Err(Error::CommandTooLarge { .. }) => assert!(seen.is_empty(), "{case}"),
                    Err(other) => panic!("{case}: {other:?}"),
                }
            }
        }
    }
    assert!(enveloped > 1000, "{enveloped}");
}

/// A limitation, pinned: a string has no start marker, so a host that begins again after a failed exchange is
/// appended to what the card still holds, and the command that results is not the one sent. A reset, any other
/// header or an empty ENVELOPE ends the string first.
#[test]
fn a_string_begun_again_is_appended_unless_something_ended_the_first() {
    let string = extended(503, None);
    let again = |rig: &mut LongRig| {
        let step = rig.envelope(0x00, &string[..255]);
        rig.sent(step) == [0x90, 0x00]
    };
    let mut rig = LongRig::new(1024);
    assert!(again(&mut rig));
    // 255 + 255 is 7 + Nc: the retry's first segment "completes" the command.
    assert_eq!(
        rig.envelope(0x00, &string[..255]),
        CardStep::Header([0x00, 0xDB, 0x3F, 0xFF, 0])
    );
    rig.step(CardEvent::Transfer(Transfer::Incoming));
    assert_eq!(rig.command[..255], string[..255]);
    assert_eq!(rig.command[255..510], string[..255]);

    for end in [
        None,
        Some([0x00, 0xC2, 0, 0, 0]),
        Some([0x00, 0xA4, 4, 0, 0]),
    ] {
        let mut rig = LongRig::new(1024);
        assert!(again(&mut rig));
        match end {
            None => rig.card.reset(),
            Some(header) => match rig.feed(&header) {
                CardStep::Header(_) => {
                    rig.step(CardEvent::Refuse(StatusWord(0x6D00)));
                }
                step => assert_eq!(rig.status(step), 0x6700),
            },
        }
        assert!(again(&mut rig), "{end:02X?}");
        assert!(matches!(
            rig.envelope(0x00, &string[255..]),
            CardStep::Header(_)
        ));
        rig.step(CardEvent::Transfer(Transfer::Incoming));
        assert_eq!(rig.command[..510], string[..], "{end:02X?}");
    }
}

/// ISO/IEC 7816-3:2006 §12.2.7: "the absence of data bytes means end of data string". A host that says so after
/// a whole string gets the status of the command again, and nothing held is lost.
#[test]
fn an_empty_envelope_after_a_whole_string_repeats_the_status_and_keeps_the_response() {
    let terminator = [0x01, 0xC2, 0, 0, 0];
    let cases: [(&[u8], u16, &[u8]); 3] = [
        (&[1, 2, 3], 0x9000, &[0x61, 3]),
        (&[], 0x9000, &[0x90, 0x00]),
        (&[], 0x6A80, &[0x6A, 0x80]),
    ];
    for le in [None, Some([0x01, 0x00])] {
        for (data, sw, status) in cases {
            let string = extended(300, le);
            let mut rig = LongRig::new(1024);
            rig.envelope(0x01, &string[..255]);
            let step = rig.envelope(0x01, &string[255..]);
            if le.is_none() {
                rig.step(CardEvent::Transfer(Transfer::IncomingThenOutgoing));
            } else {
                assert!(matches!(step, CardStep::Command { .. }));
            }
            let response = apdu(data, sw);
            let step = rig
                .card
                .step(CardEvent::Respond, &response, &mut rig.tx, &mut rig.command)
                .unwrap();
            assert_eq!(rig.sent(step), status);
            for _ in 0..2 {
                let step = rig.feed(&terminator);
                assert_eq!(rig.sent(step), status, "{le:?} {sw:04X}");
                assert_eq!(rig.card.held_len(), data.len());
            }
            if sw == 0x9000 {
                let mut step = CardStep::Receive;
                for b in get_response(0x01, 3) {
                    step = rig
                        .card
                        .step(CardEvent::Character(b), &response, &mut rig.tx, &mut [])
                        .unwrap();
                }
                let want = if data.is_empty() {
                    vec![0x90, 0x00]
                } else {
                    outgoing(0xC0, data, 0x9000)
                };
                assert_eq!(rig.sent(step), want);
                // Another header has passed: an empty ENVELOPE ends nothing now.
                let step = rig.feed(&terminator);
                assert_eq!(rig.status(step), 0x6700);
            }
        }
    }
    // Refused, the status is repeated too. Another CLA or P1 P2 is no end of that string.
    let string = extended(300, None);
    for (header, sw) in [
        ([0x00, 0xC2, 0, 0, 0], 0x6982),
        ([0x01, 0xC2, 0, 0, 0], 0x6700),
        ([0x00, 0xC2, 1, 0, 0], 0x6A86),
    ] {
        let mut rig = LongRig::new(1024);
        rig.envelope(0x00, &string[..255]);
        rig.envelope(0x00, &string[255..]);
        rig.step(CardEvent::Refuse(StatusWord(0x6982)));
        let step = rig.feed(&header);
        assert_eq!(rig.status(step), sw, "{header:02X?}");
    }
    // A command that did not come by ENVELOPE leaves no string to end.
    let mut rig = LongRig::new(1024);
    assert!(matches!(
        rig.feed(&[0x00, 0xA4, 4, 0, 0]),
        CardStep::Header(_)
    ));
    rig.step(CardEvent::Refuse(StatusWord(0x6A82)));
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 0]);
    assert_eq!(rig.status(step), 0x6700);
    // A reset forgets it.
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    rig.envelope(0x00, &string[255..]);
    rig.step(CardEvent::Refuse(StatusWord(0x6982)));
    rig.card.reset();
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 0]);
    assert_eq!(rig.status(step), 0x6700);
}

/// Every way a begun string is broken off leaves GET RESPONSE refused until a command has reached the
/// application: what it would fetch is not the answer to the command in the string.
#[test]
fn a_string_broken_off_by_its_own_envelope_refuses_get_response() {
    let string = extended(300, None);
    let refused = |rig: &mut LongRig, sw: u16, step: CardStep| {
        assert_eq!(rig.status(step), sw);
        let step = rig.feed(&get_response(0x00, 0));
        assert_eq!(rig.status(step), 0x6985, "after {sw:04X}");
    };
    // An empty ENVELOPE, a segment that overflows, one past 9 + Nc.
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 0]);
    refused(&mut rig, 0x6700, step);
    let mut rig = LongRig::new(300);
    rig.envelope(0x00, &string[..4]);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 255]);
    rig.sent(step);
    let step = rig.feed(&string[4..259]);
    refused(&mut rig, 0x6700, step);
    let mut rig = LongRig::new(100);
    rig.envelope(0x00, &string[..4]);
    let step = rig.feed(&[0x00, 0xC2, 0, 0, 200]);
    refused(&mut rig, 0x6700, step);
    let mut rig = LongRig::new(1024);
    rig.envelope(0x00, &string[..255]);
    let step = rig.envelope(0x00, &[0; 200]);
    refused(&mut rig, 0x6700, step);
    // A bad Lc in the first segment.
    let mut rig = LongRig::new(1024);
    let step = rig.envelope(0x00, &[0, 0xDB, 0, 0, 1]);
    refused(&mut rig, 0x6700, step);
}

/// A card whose buffer cannot take the command answers the first ENVELOPE, and the driver returns that.
#[test]
fn a_card_without_room_ends_the_drivers_envelopes_at_the_first() {
    let data = pattern(300);
    let mut rig = Rig::new();
    let got = through_the_driver(
        &mut rig,
        Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(&data),
        T0Options::DEFAULT,
        Transfer::Incoming,
        &mut |c| panic!("{c:02X?}"),
    );
    assert_eq!(got, (vec![], 0x6700));
}
