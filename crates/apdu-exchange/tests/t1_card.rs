//! The T=1 card-side state machine against ISO/IEC 7816-3:2006 §11.6 and §12.3, with `T1Engine` (the
//! interface-device side of this crate) as the peer, and byte for byte on its own.
//!
//! The standard's Annex A shows its scenarios as figures without byte values, so every block here is
//! `constructed`: `blk` appends the exclusive-or of §11.3.4, computed by this file, not by the crate. The
//! peer tests prove the two sides agree with each other, which is only as strong as the peer; the byte-level
//! tests state the rule they exercise.

use apdu_core::t1::{Edc, Params, crc16};
use apdu_exchange::t1::{Event, Step, T1Engine, T1Error};
use apdu_exchange::t1_card::{CardEvent, CardStep, ChainTurn, T1Card};

fn blk(body: &[u8]) -> Vec<u8> {
    let mut v = body.to_vec();
    v.push(body.iter().fold(0, |a, b| a ^ b));
    v
}

fn payload(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(seed))
        .collect()
}

struct Harness {
    card: T1Card,
    tx: [u8; 258],
    cmd: [u8; 700],
}

impl Harness {
    fn new() -> Self {
        Self {
            card: T1Card::new(Params::DEFAULT).unwrap(),
            tx: [0; 258],
            cmd: [0; 700],
        }
    }

    fn ev(&mut self, event: CardEvent<'_>, resp: &[u8]) -> Result<CardStep, T1Error> {
        self.card.step(event, resp, &mut self.tx, &mut self.cmd)
    }

    /// The step must be a send; returns the block.
    fn sent(&mut self, event: CardEvent<'_>, resp: &[u8]) -> Vec<u8> {
        match self.ev(event, resp).unwrap() {
            CardStep::Send { len, .. } => self.tx[..len].to_vec(),
            other => panic!("expected a block to send, got {other:?}"),
        }
    }

    fn recv(&mut self, block: &[u8]) -> Vec<u8> {
        self.sent(CardEvent::Received(block), &[])
    }
}

// --- against the interface-device engine ------------------------------------------------------

struct Pair {
    dev: T1Engine,
    card: Harness,
    dtx: [u8; 258],
    dout: [u8; 700],
}

impl Pair {
    fn new() -> Self {
        Self {
            dev: T1Engine::new(Params::DEFAULT, 0).unwrap(),
            card: Harness::new(),
            dtx: [0; 258],
            dout: [0; 700],
        }
    }

    fn dev(&mut self, command: &[u8], event: Event<'_>) -> Result<Step, T1Error> {
        self.dev.step(command, event, &mut self.dtx, &mut self.dout)
    }

    /// Runs one command to its response; returns what the card saw as the command, what the device got as the
    /// response, and the BWT multipliers the device was told to wait.
    fn exchange(&mut self, command: &[u8], response: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (mut seen, mut waits) = (Vec::new(), Vec::new());
        let mut step = self.dev(command, Event::Start).unwrap();
        loop {
            let (len, mult) = match step {
                Step::Send {
                    len,
                    bwt_multiplier,
                } => (len, bwt_multiplier),
                Step::Done { len } => return (seen, self.dout[..len].to_vec(), waits),
                other @ Step::WarmReset => panic!("unexpected {other:?}"),
            };
            waits.push(mult);
            let block = self.dtx[..len].to_vec();
            let mut cstep = self.card.ev(CardEvent::Received(&block), response).unwrap();
            if let CardStep::Command { len } = cstep {
                seen = self.card.cmd[..len].to_vec();
                cstep = self.card.ev(CardEvent::Respond, response).unwrap();
            }
            let CardStep::Send { len, .. } = cstep else {
                panic!("card: {cstep:?}")
            };
            let reply = self.card.tx[..len].to_vec();
            step = self.dev(command, Event::Received(&reply)).unwrap();
        }
    }
}

#[test]
fn the_card_and_the_engine_exchange_commands_and_responses_of_every_shape() {
    // rules 2.1, 2.2, 5, §11.6.2.2: chained either way, at 32 bytes per block, and exactly at the limit.
    for (c, r) in [
        (4, 2),
        (32, 32),
        (33, 1),
        (70, 2),
        (2, 100),
        (70, 100),
        (200, 300),
        (1, 0),
    ] {
        let mut p = Pair::new();
        let (command, response) = (payload(c, 1), payload(r, 7));
        let (seen, got, _) = p.exchange(&command, &response);
        assert_eq!(seen, command, "command {c}/{r}");
        assert_eq!(got, response, "response {c}/{r}");
        // sequence numbers stay in step for a second and a third exchange
        for round in ["again", "third"] {
            let (seen, got, _) = p.exchange(&command, &response);
            assert_eq!(
                (seen, got),
                (command.clone(), response.clone()),
                "{c}/{r} {round}"
            );
        }
    }
}

#[test]
fn the_card_s_waiting_time_extension_reaches_the_engine_as_a_multiplier() {
    // rule 3: S(WTX request) from the card after the I-block; the engine answers with the same INF and waits
    // that many BWT; the card then sends the response.
    let mut p = Pair::new();
    let command = payload(10, 3);
    let Step::Send { len, .. } = p.dev(&command, Event::Start).unwrap() else {
        panic!()
    };
    let block = p.dtx[..len].to_vec();
    let CardStep::Command { .. } = p.card.ev(CardEvent::Received(&block), &[]).unwrap() else {
        panic!()
    };
    let wtx = p.card.sent(CardEvent::RequestWtx(3), &[]);
    assert_eq!(wtx, blk(&[0x00, 0xC3, 0x01, 0x03]));
    let Step::Send {
        len,
        bwt_multiplier,
    } = p.dev(&command, Event::Received(&wtx)).unwrap()
    else {
        panic!()
    };
    assert_eq!(bwt_multiplier, 3);
    let answer = p.dtx[..len].to_vec();
    assert_eq!(answer, blk(&[0x00, 0xE3, 0x01, 0x03]));
    // the card takes the response and goes back to work: nothing is sent
    assert_eq!(
        p.card.ev(CardEvent::Received(&answer), &[]).unwrap(),
        CardStep::Wait
    );
    let response = payload(5, 9);
    let reply = p.card.sent(CardEvent::Respond, &response);
    let Step::Done { len } = p.dev(&command, Event::Received(&reply)).unwrap() else {
        panic!()
    };
    assert_eq!(&p.dout[..len], response);
}

#[test]
fn an_ifs_request_of_the_engine_changes_the_size_of_the_cards_blocks() {
    // rule 4: the interface device's S(IFS request) sets IFSD; the card answers with the same INF and its next
    // response is cut at 16 bytes (constructed: a 40-byte response is 16 + 16 + 8).
    let mut p = Pair::new();
    let Step::Send { len, .. } = p.dev(&[], Event::StartIfsRequest(16)).unwrap() else {
        panic!()
    };
    let req = p.dtx[..len].to_vec();
    assert_eq!(req, blk(&[0x00, 0xC1, 0x01, 0x10]));
    let reply = p.card.recv(&req);
    assert_eq!(reply, blk(&[0x00, 0xE1, 0x01, 0x10]));
    assert_eq!(p.card.card.ifsd(), 16);
    let Step::Done { .. } = p.dev(&[], Event::Received(&reply)).unwrap() else {
        panic!()
    };
    let response = payload(40, 2);
    let (_, got, _) = p.exchange(&payload(3, 1), &response);
    assert_eq!(got, response);
    // the first block of the response, as the card builds it
    let mut c = Harness::new();
    c.recv(&blk(&[0x00, 0xC1, 0x01, 0x10]));
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0xAA])), &[])
        .unwrap();
    let first = c.sent(CardEvent::Respond, &response);
    assert_eq!(&first[..3], [0x00, 0x20, 16]); // I(0,1) of 16 bytes
}

#[test]
fn s_resynch_request_of_the_engine_restarts_the_card() {
    // rule 6: the card answers S(RESYNCH response), N(S) of both sides is 0 again, the exchange in progress is dropped.
    let mut p = Pair::new();
    // after one exchange the interface device's N(S) is 1 and the card's, not yet acknowledged, is 0; after two both are 1
    p.exchange(&payload(3, 1), &payload(3, 2));
    p.exchange(&payload(3, 1), &payload(3, 2));
    let Step::Send { len, .. } = p.dev(&[], Event::StartResynch).unwrap() else {
        panic!()
    };
    let req = p.dtx[..len].to_vec();
    assert_eq!(
        p.card.ev(CardEvent::Received(&req), &[]).unwrap(),
        CardStep::Send {
            len: 4,
            drops_command: true
        }
    );
    let reply = p.card.tx[..4].to_vec();
    assert_eq!(reply, blk(&[0x00, 0xE0, 0x00]));
    assert_eq!(
        p.dev(&[], Event::Received(&reply)),
        Err(T1Error::Resynchronised)
    );
    let command = payload(50, 4);
    let (seen, got, _) = p.exchange(&command, &payload(3, 5));
    assert_eq!((seen, got), (command, payload(3, 5)));
}

#[test]
fn an_abort_of_the_engine_is_answered_and_drops_the_command() {
    // rule 9: the engine aborts the chain of its own command; the card answers S(ABORT response) and forgets
    // the partial command, which the next command does not see.
    let mut p = Pair::new();
    let command = payload(70, 1);
    let Step::Send { len, .. } = p.dev(&command, Event::Start).unwrap() else {
        panic!()
    };
    p.dev.request_abort().unwrap();
    let first = p.dtx[..len].to_vec();
    let r = p.card.recv(&first);
    let Step::Send { len, .. } = p.dev(&command, Event::Received(&r)).unwrap() else {
        panic!()
    };
    let abort = p.dtx[..len].to_vec();
    assert_eq!(abort, blk(&[0x00, 0xC2, 0x00]));
    assert_eq!(
        p.card.ev(CardEvent::Received(&abort), &[]).unwrap(),
        CardStep::Send {
            len: 4,
            drops_command: true
        }
    );
    let reply = p.card.tx[..4].to_vec();
    assert_eq!(reply, blk(&[0x00, 0xE2, 0x00]));
    assert_eq!(
        p.dev(&command, Event::Received(&reply)),
        Err(T1Error::Aborted)
    );
    // recover as the engine asks: resynchronise, then a short command arrives whole
    let Step::Send { len, .. } = p.dev(&[], Event::StartResynch).unwrap() else {
        panic!()
    };
    let req = p.dtx[..len].to_vec();
    let reply = p.card.recv(&req);
    assert_eq!(
        p.dev(&[], Event::Received(&reply)),
        Err(T1Error::Resynchronised)
    );
    let short = payload(5, 8);
    let (seen, _, _) = p.exchange(&short, &payload(1, 1));
    assert_eq!(seen, short);
}

// --- the card's own rules, byte for byte --------------------------------------------------------

#[test]
fn a_complete_command_is_reported_and_the_response_is_one_i_block() {
    // rule 1, rule 2.1, §12.3: the I-block of the interface device is the command, the card's I-block the response.
    let mut c = Harness::new();
    let out = c
        .ev(
            CardEvent::Received(&blk(&[0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00])),
            &[],
        )
        .unwrap();
    assert_eq!(out, CardStep::Command { len: 4 });
    assert_eq!(&c.cmd[..4], [0x00, 0xA4, 0x04, 0x00]);
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x90, 0x00]),
        blk(&[0x00, 0x00, 0x02, 0x90, 0x00])
    );
}

#[test]
fn a_chained_command_is_acknowledged_with_r_n_r_and_concatenated() {
    // rule 2.2, rule 5: I(0,1) is answered R(1), I(1,0) completes the command.
    let mut c = Harness::new();
    let b = c.recv(&blk(&[0x00, 0x20, 0x02, 0xAA, 0xBB]));
    assert_eq!(b, blk(&[0x00, 0x90, 0x00])); // R(1), error-free
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0xCC])), &[])
            .unwrap(),
        CardStep::Command { len: 3 }
    );
    assert_eq!(&c.cmd[..3], [0xAA, 0xBB, 0xCC]);
}

#[test]
fn a_chained_response_waits_for_the_r_blocks_of_the_interface_device() {
    // rule 5: 70 bytes at IFSD 32 are I(0,1), I(1,1), I(0,0), each released by R(N(R)) with N(R) not our N(S).
    let resp = payload(70, 0);
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    let b1 = c.sent(CardEvent::Respond, &resp);
    assert_eq!(&b1[..3], [0x00, 0x20, 32]);
    let b2 = c.sent(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &resp); // R(1)
    assert_eq!(&b2[..3], [0x00, 0x60, 32]); // I(1,1)
    let b3 = c.sent(CardEvent::Received(&blk(&[0x00, 0x80, 0x00])), &resp); // R(0)
    assert_eq!(&b3[..3], [0x00, 0x00, 6]); // I(0,0)
    assert_eq!(&b3[3..9], &resp[64..]);
}

#[test]
fn r_n_r_equal_to_our_ns_asks_for_the_i_block_again() {
    // rule 7.1 from the other side: R(0) after our I(0,0) says "send I(0) again".
    let resp = payload(5, 0);
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    let b1 = c.sent(CardEvent::Respond, &resp);
    let again = c.sent(CardEvent::Received(&blk(&[0x00, 0x81, 0x00])), &resp); // R(0), code 0001
    assert_eq!(again, b1);
}

#[test]
fn the_next_command_acknowledges_the_last_response_block() {
    // rule 2.1: I(1, M) from the interface device acknowledges the card's I(0, 0); the next response is I(1, M).
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    c.sent(CardEvent::Respond, &[0x90, 0x00]);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0x66])), &[])
            .unwrap(),
        CardStep::Command { len: 1 }
    );
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x90, 0x00]),
        blk(&[0x00, 0x40, 0x02, 0x90, 0x00])
    );
}

#[test]
fn an_invalid_first_block_is_answered_with_r_0() {
    // rule 7.5 and §11.3.2.2: a bad LRC gives R(0) with `0001`, any other fault `0010`; N(R) is 0, nothing was accepted.
    let mut c = Harness::new();
    let mut bad = blk(&[0x00, 0x00, 0x01, 0x55]);
    *bad.last_mut().unwrap() ^= 0xFF;
    assert_eq!(c.recv(&bad), blk(&[0x00, 0x81, 0x00]));
    assert_eq!(c.recv(&blk(&[0x00, 0x00, 0x02])), blk(&[0x00, 0x81, 0x00])); // the R-block is sent again (rule 7.2)
}

#[test]
fn the_card_stays_silent_after_the_second_failure_in_succession() {
    // rule 7.4.3: "after a second attempt in succession, it remains in reception mode" (the count is the crate's reading)
    let mut c = Harness::new();
    let junk = [0x00, 0x00];
    c.recv(&junk);
    c.recv(&junk);
    assert_eq!(
        c.ev(CardEvent::Received(&junk), &[]).unwrap(),
        CardStep::Wait
    );
    // a good block clears the count
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
            .unwrap(),
        CardStep::Command { len: 1 }
    );
}

#[test]
fn a_block_with_the_wrong_n_s_or_too_long_for_ifsc_is_not_taken() {
    // §11.6.2.1 (N(S) alternates), §11.6.3.1 (LEN above IFSC is invalid): both are answered with R(0), code `0010`.
    let mut c = Harness::new();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x40, 0x01, 0x55])),
        blk(&[0x00, 0x82, 0x00])
    );
    let mut c = T1Card::new(Params {
        ifsc: 4,
        ..Params::DEFAULT
    })
    .unwrap();
    let (mut tx, mut cmd) = ([0u8; 258], [0u8; 64]);
    let long = blk(&[0x00, 0x00, 0x05, 1, 2, 3, 4, 5]);
    let CardStep::Send { len, .. } = c
        .step(CardEvent::Received(&long), &[], &mut tx, &mut cmd)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(&tx[..len], blk(&[0x00, 0x82, 0x00]));
}

#[test]
fn only_the_card_asks_for_more_time_and_ifs_00_and_ff_are_not_taken() {
    // rule 3 (S(WTX request) is the card's), rule 4 and §11.4.2 (IFS `01` to `FE`).
    let mut c = Harness::new();
    assert_eq!(
        c.recv(&blk(&[0x00, 0xC3, 0x01, 0x02])),
        blk(&[0x00, 0x82, 0x00])
    );
    assert_eq!(
        c.recv(&blk(&[0x00, 0xC1, 0x01, 0x00])),
        blk(&[0x00, 0x82, 0x00])
    );
    let mut c = Harness::new();
    assert_eq!(
        c.recv(&blk(&[0x00, 0xC1, 0x01, 0xFF])),
        blk(&[0x00, 0x82, 0x00])
    );
    assert_eq!(c.card.ifsd(), 32);
}

#[test]
fn the_addresses_of_the_reply_are_the_swap_of_the_request() {
    // §11.3.2.1: SAD in bits 1-3, DAD in bits 5-7. A block from SAD 1 to DAD 2 (`21`) is answered from 2 to 1 (`12`).
    let mut c = Harness::new();
    let b = c.recv(&blk(&[0x21, 0x20, 0x01, 0x55]));
    assert_eq!(b, blk(&[0x12, 0x90, 0x00]));
}

#[test]
fn an_unanswered_wtx_request_is_repeated_when_the_reply_is_invalid() {
    // rule 7.3: S(WTX request) transmitted and the response is not S(WTX response): the request is sent again.
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    let w = c.sent(CardEvent::RequestWtx(2), &[]);
    assert_eq!(c.recv(&[0x00, 0xE3]), w);
    // a response with another INF is not its answer either
    assert_eq!(c.recv(&blk(&[0x00, 0xE3, 0x01, 0x03])), w);
    // the right one is
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE3, 0x01, 0x02])), &[])
            .unwrap(),
        CardStep::Wait
    );
}

#[test]
fn respond_and_wtx_need_a_command_and_a_response_cannot_outrun_the_wtx_answer() {
    let mut c = Harness::new();
    assert_eq!(c.ev(CardEvent::Respond, &[]), Err(T1Error::NoTransaction));
    assert_eq!(
        c.ev(CardEvent::RequestWtx(1), &[]),
        Err(T1Error::NoTransaction)
    );
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    c.sent(CardEvent::RequestWtx(1), &[]);
    assert_eq!(c.ev(CardEvent::Respond, &[]), Err(T1Error::Busy));
}

#[test]
fn an_r_block_while_the_card_is_working_is_not_answered() {
    // The interface device's time-out R-block (rule 7.1) reaches a card that is still executing: nothing to send yet.
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x82, 0x00])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x90]),
        blk(&[0x00, 0x00, 0x01, 0x90])
    );
}

#[test]
fn a_command_that_outgrows_the_buffer_is_refused() {
    let mut c = T1Card::new(Params::DEFAULT).unwrap();
    let (mut tx, mut cmd) = ([0u8; 258], [0u8; 3]);
    assert_eq!(
        c.step(
            CardEvent::Received(&blk(&[0x00, 0x00, 0x04, 1, 2, 3, 4])),
            &[],
            &mut tx,
            &mut cmd
        ),
        Err(T1Error::CommandBufferTooSmall {
            needed: 4,
            available: 3
        })
    );
}

#[test]
fn ifsc_00_and_ff_cannot_start_a_card() {
    for ifsc in [0x00, 0xFF] {
        let p = Params {
            ifsc,
            ..Params::DEFAULT
        };
        assert_eq!(T1Card::new(p).err(), Some(T1Error::InvalidIfs(ifsc)));
    }
}

#[test]
fn r_blocks_while_the_card_is_working_do_not_count_against_a_later_invalid_block() {
    // rule 7.4.3 counts failures to receive an error-free block; an error-free R-block that arrives while the card
    // is working (the interface device's time-out R-block) is not one.
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    for _ in 0..3 {
        assert_eq!(
            c.ev(CardEvent::Received(&blk(&[0x00, 0x82, 0x00])), &[])
                .unwrap(),
            CardStep::Wait
        );
    }
    c.sent(CardEvent::Respond, &[0x90, 0x00]);
    // rule 7.1: an invalid block after the card's I-block is answered with R(N(R)), N(R) = 1
    assert_eq!(c.recv(&[0x00, 0x00]), blk(&[0x00, 0x92, 0x00]));
}

#[test]
fn a_next_command_that_does_not_fit_leaves_the_last_response_block_unacknowledged() {
    // §11.6.2.1: the next I-block acknowledges the card's I(0, 0) only if the card takes it. Refused for want of
    // room, it changes nothing: the block can be given again with a larger buffer.
    let mut c = T1Card::new(Params::DEFAULT).unwrap();
    let (mut tx, mut cmd, mut small) = ([0u8; 259], [0u8; 16], [0u8; 1]);
    let resp = [0x90, 0x00];
    let first = blk(&[0x00, 0x00, 0x01, 0x55]);
    c.step(CardEvent::Received(&first), &[], &mut tx, &mut cmd)
        .unwrap();
    c.step(CardEvent::Respond, &resp, &mut tx, &mut cmd)
        .unwrap();
    let next = blk(&[0x00, 0x40, 0x02, 0x66, 0x77]);
    assert_eq!(
        c.step(CardEvent::Received(&next), &resp, &mut tx, &mut small),
        Err(T1Error::CommandBufferTooSmall {
            needed: 2,
            available: 1
        })
    );
    // R(0): the interface device still asks for the card's I(0, 0)
    let again = blk(&[0x00, 0x82, 0x00]);
    assert_eq!(
        c.step(CardEvent::Received(&again), &resp, &mut tx, &mut cmd),
        Ok(CardStep::Send {
            len: 6,
            drops_command: false
        })
    );
    assert_eq!(&tx[..6], blk(&[0x00, 0x00, 0x02, 0x90, 0x00]));
    assert_eq!(
        c.step(CardEvent::Received(&next), &resp, &mut tx, &mut cmd),
        Ok(CardStep::Command { len: 2 })
    );
    c.step(CardEvent::Respond, &resp, &mut tx, &mut cmd)
        .unwrap();
    assert_eq!(&tx[..6], blk(&[0x00, 0x40, 0x02, 0x90, 0x00]));
}

#[test]
fn the_cards_n_s_alternates_past_an_i_block_dropped_by_an_abort() {
    // §11.6.2.1 ("the value alternates after transmitting each I-block"), Annex A scenarios 27 and 28: an abort
    // does not take a number back. Constructed: the card sends I(0, 1), the interface device aborts the chain,
    // and the card's next I-block is I(1, _).
    let mut c = Harness::new();
    let long = payload(40, 0);
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    assert_eq!(c.sent(CardEvent::Respond, &long)[1], 0x20);
    assert_eq!(c.recv(&blk(&[0x00, 0xC2, 0x00])), blk(&[0x00, 0xE2, 0x00]));
    c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0x66])), &[])
        .unwrap();
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x90, 0x00]),
        blk(&[0x00, 0x40, 0x02, 0x90, 0x00])
    );
}

#[test]
fn s_resynch_request_restores_the_expected_n_s_and_ifsd() {
    // rule 6, rule 6.3: the protocol is initiated again. Constructed: one I-block has been taken (N(S) 1 is
    // expected) and IFSD is 16 when the S(RESYNCH request) arrives.
    let mut c = Harness::new();
    c.recv(&blk(&[0x00, 0xC1, 0x01, 0x10]));
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    c.recv(&blk(&[0x00, 0xC0, 0x00]));
    assert_eq!(c.card.ifsd(), 32);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x66])), &[])
            .unwrap(),
        CardStep::Command { len: 1 }
    );
}

// --- the card's own requests (rules 4, 8, 9) ----------------------------------------------------

/// A card that has taken the command `55` in I(0, 0) and is working on it.
fn working() -> Harness {
    let mut c = Harness::new();
    c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x55])), &[])
        .unwrap();
    c
}

#[test]
fn the_card_aborts_its_own_chained_response() {
    // Annex A scenario 26, constructed bytes: I(0,1), R(1), S(ABORT request), S(ABORT response), I(1,0), I(1,0).
    let mut c = working();
    let long = payload(40, 0);
    assert_eq!(c.sent(CardEvent::Respond, &long)[1], 0x20);
    c.card.request_abort().unwrap();
    assert_eq!(
        c.sent(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &long),
        blk(&[0x00, 0xC2, 0x00])
    );
    assert_eq!(c.ev(CardEvent::Respond, &long), Err(T1Error::Busy));
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE2, 0x00])), &long)
            .unwrap(),
        CardStep::Aborted
    );
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x6F, 0x00]),
        blk(&[0x00, 0x40, 0x02, 0x6F, 0x00])
    );
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0x66])), &[])
            .unwrap(),
        CardStep::Command { len: 1 }
    );
}

#[test]
fn the_card_aborts_a_chained_command_and_gives_back_the_right_to_transmit() {
    // Annex A scenario 27, constructed bytes: I(0,1), R(1), I(1,1), S(ABORT request), S(ABORT response), R(0),
    // I(0,0).
    let mut c = Harness::new();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x20, 0x01, 0x11])),
        blk(&[0x00, 0x90, 0x00])
    );
    c.card.request_abort().unwrap();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x60, 0x01, 0x22])),
        blk(&[0x00, 0xC2, 0x00])
    );
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE2, 0x00])), &[])
            .unwrap(),
        CardStep::Send {
            len: 4,
            drops_command: true
        }
    );
    assert_eq!(c.tx[..4], blk(&[0x00, 0x80, 0x00])[..]);
    // the partial command is gone
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x00, 0x01, 0x33])), &[])
            .unwrap(),
        CardStep::Command { len: 1 }
    );
    assert_eq!(c.cmd[0], 0x33);
}

#[test]
fn an_abort_of_the_card_needs_a_chain_and_does_not_outlive_it() {
    let mut c = Harness::new();
    assert_eq!(c.card.request_abort(), Err(T1Error::NoTransaction));
    c.recv(&blk(&[0x00, 0x20, 0x01, 0x11]));
    c.card.request_abort().unwrap();
    // the chain ends before the card's next turn inside it
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0x22])), &[])
            .unwrap(),
        CardStep::Command { len: 2 }
    );
    assert_eq!(c.card.request_abort(), Err(T1Error::NoTransaction));
    // so the chained response that follows is not aborted
    let long = payload(40, 0);
    c.sent(CardEvent::Respond, &long);
    assert_eq!(
        c.sent(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &long)[1],
        0x40
    );
}

#[test]
fn an_abort_request_of_the_card_lapses_with_the_response_or_a_resynchronisation() {
    // Constructed. The last block of a response is out when the card asks: the next command is not aborted.
    let mut c = working();
    c.sent(CardEvent::Respond, &[0x90, 0x00]);
    c.card.request_abort().unwrap();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x60, 0x01, 0x22])),
        blk(&[0x00, 0x80, 0x00])
    );
    // the same after S(RESYNCH request) drops the chain that was to be aborted
    c.card.request_abort().unwrap();
    c.recv(&blk(&[0x00, 0xC0, 0x00]));
    assert_eq!(
        c.recv(&blk(&[0x00, 0x20, 0x01, 0x11])),
        blk(&[0x00, 0x90, 0x00])
    );
}

#[test]
fn an_unanswered_s_abort_request_of_the_card_is_sent_again() {
    // rule 7.3, rule 7.4.3; an S(IFS request) is not its answer.
    let mut c = Harness::new();
    c.recv(&blk(&[0x00, 0x20, 0x01, 0x11]));
    c.card.request_abort().unwrap();
    let abort = blk(&[0x00, 0xC2, 0x00]);
    assert_eq!(c.recv(&blk(&[0x00, 0x60, 0x01, 0x22])), abort);
    assert_eq!(c.recv(&blk(&[0x00, 0xC1, 0x01, 0x20])), abort);
    assert_eq!(c.recv(&blk(&[0x00, 0x90, 0x00])), abort);
    assert_eq!(c.ev(CardEvent::Corrupt, &[]).unwrap(), CardStep::Wait);
}

#[test]
fn the_card_offers_a_new_ifsc_while_it_works() {
    // rule 4, Annex A scenario 3, constructed bytes: I(0,0), S(IFS request), S(IFS response), I(0,0).
    let mut c = Harness::new();
    assert_eq!(
        c.ev(CardEvent::RequestIfs(0x40), &[]),
        Err(T1Error::NoTransaction)
    );
    let mut c = working();
    for bad in [0x00, 0xFF] {
        assert_eq!(
            c.ev(CardEvent::RequestIfs(bad), &[]),
            Err(T1Error::InvalidIfs(bad))
        );
    }
    assert_eq!(
        c.sent(CardEvent::RequestIfs(0x40), &[]),
        blk(&[0x00, 0xC1, 0x01, 0x40])
    );
    assert_eq!(c.ev(CardEvent::Respond, &[0x90, 0x00]), Err(T1Error::Busy));
    assert_eq!(c.card.ifsc(), 32);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE1, 0x01, 0x40])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.card.ifsc(), 0x40);
    assert_eq!(
        c.sent(CardEvent::Respond, &[0x90, 0x00]),
        blk(&[0x00, 0x00, 0x02, 0x90, 0x00])
    );
    // and an I-block of the new size is taken
    let mut big = vec![0x00, 0x40, 0x40];
    big.extend(payload(0x40, 0));
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&big)), &[0x90, 0x00])
            .unwrap(),
        CardStep::Command { len: 0x40 }
    );
}

#[test]
fn the_card_repeats_its_s_ifs_request_once_and_then_only_listens() {
    // rule 8: "a maximum of one more S(IFS request) ... After the second failure, it remains in reception mode".
    // Annex A scenario 16 shows the R(0) of the interface device answered by the request again.
    let mut c = working();
    let request = blk(&[0x00, 0xC1, 0x01, 0x40]);
    assert_eq!(c.sent(CardEvent::RequestIfs(0x40), &[]), request);
    assert_eq!(c.recv(&blk(&[0x00, 0x82, 0x00])), request);
    assert_eq!(c.ev(CardEvent::Corrupt, &[]).unwrap(), CardStep::Wait);
    // a response with another INF does not answer it
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE1, 0x01, 0x41])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.card.ifsc(), 32);
    // in reception mode a good answer is still taken
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE1, 0x01, 0x40])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.card.ifsc(), 0x40);
}

#[test]
fn an_s_ifs_request_of_the_engine_does_not_answer_the_cards() {
    let mut c = working();
    let request = blk(&[0x00, 0xC1, 0x01, 0x40]);
    c.sent(CardEvent::RequestIfs(0x40), &[]);
    assert_eq!(c.recv(&blk(&[0x00, 0xC1, 0x01, 0x10])), request);
    assert_eq!(c.card.ifsd(), 32);
}

#[test]
fn the_card_s_s_ifs_request_reaches_the_engine() {
    let mut p = Pair::new();
    let Step::Send { len, .. } = p.dev(&[1], Event::Start).unwrap() else {
        panic!()
    };
    let first = p.dtx[..len].to_vec();
    p.card.ev(CardEvent::Received(&first), &[]).unwrap();
    let req = p.card.sent(CardEvent::RequestIfs(100), &[]);
    let Step::Send { len, .. } = p.dev(&[1], Event::Received(&req)).unwrap() else {
        panic!()
    };
    assert_eq!(p.dev.ifsc(), 100);
    let ack = p.dtx[..len].to_vec();
    p.card.ev(CardEvent::Received(&ack), &[]).unwrap();
    assert_eq!(p.card.card.ifsc(), 100);
    let reply = p.card.sent(CardEvent::Respond, &[0x90, 0x00]);
    assert_eq!(
        p.dev(&[1], Event::Received(&reply)),
        Ok(Step::Done { len: 2 })
    );
}

#[test]
fn the_engine_and_the_card_go_on_after_an_abort_of_the_card() {
    // Scenarios 26 and 27 between the two sides of this crate: the next command needs no resynchronisation.
    for chained_command in [true, false] {
        let mut p = Pair::new();
        let command = payload(if chained_command { 100 } else { 3 }, 1);
        let response = payload(if chained_command { 2 } else { 100 }, 2);
        let mut step = p.dev(&command, Event::Start).unwrap();
        let ended = loop {
            let Step::Send { len, .. } = step else {
                panic!("{step:?}")
            };
            let block = p.dtx[..len].to_vec();
            let mut got = p.card.ev(CardEvent::Received(&block), &response).unwrap();
            if let CardStep::Command { .. } = got {
                got = p.card.ev(CardEvent::Respond, &response).unwrap();
            }
            if got == CardStep::Aborted {
                got = p.card.ev(CardEvent::Respond, &[0x6F, 0x00]).unwrap();
            }
            let CardStep::Send { len, .. } = got else {
                panic!("{got:?}")
            };
            let reply = p.card.tx[..len].to_vec();
            // ask as soon as the card is inside the chain; asking again is harmless
            let _ = p.card.card.request_abort();
            match p.dev(&command, Event::Received(&reply)) {
                Ok(next) => step = next,
                Err(e) => break e,
            }
        };
        assert_eq!(ended, T1Error::Aborted, "{chained_command}");
        let short = payload(5, 9);
        let (seen, got, _) = p.exchange(&short, &[0x90, 0x00]);
        assert_eq!((seen, got), (short, vec![0x90, 0x00]));
    }
}

// --- deterministic pseudo-random runs ---------------------------------------------------------

/// xorshift64*: no dependency, the same sequence on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16;
        usize::try_from(v % u64::try_from(n).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.below(256)).unwrap()
    }
}

/// Damages or loses a block; `None` is a block that never arrives. A single changed byte never passes the LRC or
/// the CRC.
fn channel(r: &mut Rng, noise: usize, mut block: Vec<u8>) -> Option<Vec<u8>> {
    if r.below(100) >= noise {
        return Some(block);
    }
    if r.below(3) == 0 {
        return None;
    }
    let i = r.below(block.len());
    block[i] ^= 1 << r.below(8);
    Some(block)
}

#[test]
#[allow(clippy::too_many_lines)] // one driver loop: card, channel and engine in turn
fn a_noisy_line_never_delivers_wrong_bytes_and_always_ends() {
    // Not vectors: lost and damaged blocks between the engine and the card, random IFSC, IFSD, EDC, lengths and
    // waiting time extensions. Every transaction ends within a bound; what is delivered is what was sent.
    let mut r = Rng(0x7816_3000_0001);
    let (mut done, mut recovered) = (0, 0);
    for run in 0..3000 {
        let params = Params {
            ifsc: [1, 4, 32, 254][r.below(4)],
            edc: if r.below(2) == 0 { Edc::Lrc } else { Edc::Crc },
            ..Params::DEFAULT
        };
        let noise = [0, 5, 20, 40][r.below(4)];
        let mut dev = T1Engine::new(params, 0x21).unwrap();
        let mut card = T1Card::new(params).unwrap();
        let (mut dtx, mut ctx) = ([0u8; 259], [0u8; 259]);
        let (mut cmd, mut out) = ([0u8; 700], [0u8; 700]);
        let ifsd = u8::try_from(1 + r.below(254)).unwrap();
        let mut negotiate = r.below(2) == 0;
        for exchange in 0..4 {
            // small blocks make short commands: a resynchronisation starts the whole command again
            let longest = if params.ifsc < 32 { 60 } else { 600 };
            let command = payload(1 + r.below(longest), r.byte());
            let response = payload(r.below(600), r.byte());
            let start = if negotiate {
                Event::StartIfsRequest(ifsd)
            } else {
                Event::Start
            };
            let mut ifs = negotiate;
            let mut step = dev.step(&command, start, &mut dtx, &mut out);
            let (mut working, mut reported) = (false, 0);
            let mut turns = 0;
            loop {
                turns += 1;
                assert!(turns < 4000, "run {run}/{exchange} does not end");
                let len = match step {
                    Ok(Step::Send { len, .. }) => len,
                    Ok(Step::Done { len }) if ifs => {
                        assert_eq!(len, 0);
                        (ifs, negotiate) = (false, false);
                        step = dev.step(&command, Event::Start, &mut dtx, &mut out);
                        continue;
                    }
                    Ok(Step::Done { len }) => {
                        assert_eq!(&out[..len], response, "run {run}/{exchange}");
                        done += 1;
                        break;
                    }
                    Ok(Step::WarmReset) => break,
                    Err(T1Error::Resynchronised) => {
                        recovered += 1;
                        (working, reported) = (false, 0);
                        let again = if ifs {
                            Event::StartIfsRequest(ifsd)
                        } else {
                            Event::Start
                        };
                        step = dev.step(&command, again, &mut dtx, &mut out);
                        continue;
                    }
                    Err(e) => panic!("engine, run {run}/{exchange}: {e:?}"),
                };
                let mut got = None;
                if let Some(block) = channel(&mut r, noise, dtx[..len].to_vec()) {
                    got = Some(
                        card.step(CardEvent::Received(&block), &response, &mut ctx, &mut cmd)
                            .unwrap(),
                    );
                }
                if let Some(CardStep::Send { drops_command, .. }) = got {
                    if drops_command {
                        working = false;
                    }
                }
                if let Some(CardStep::Command { len }) = got {
                    assert_eq!(&cmd[..len], command, "run {run}/{exchange}");
                    reported += 1;
                    assert_eq!(reported, 1, "run {run}/{exchange}: the command twice");
                    working = true;
                    if r.below(4) == 0 {
                        let mult = r.byte();
                        got = Some(
                            card.step(CardEvent::RequestWtx(mult), &[], &mut ctx, &mut cmd)
                                .unwrap(),
                        );
                    } else {
                        got = Some(CardStep::Wait);
                    }
                }
                if working && matches!(got, Some(CardStep::Wait)) {
                    match card.step(CardEvent::Respond, &response, &mut ctx, &mut cmd) {
                        Ok(sent) => {
                            got = Some(sent);
                            working = false;
                        }
                        Err(T1Error::Busy) => {}
                        Err(e) => panic!("card, run {run}/{exchange}: {e:?}"),
                    }
                }
                let reply = match got {
                    Some(CardStep::Send { len, .. }) => channel(&mut r, noise, ctx[..len].to_vec()),
                    _ => None,
                };
                let event = reply.as_deref().map_or(Event::Timeout, Event::Received);
                step = dev.step(&command, event, &mut dtx, &mut out);
            }
            if matches!(step, Ok(Step::WarmReset)) {
                break;
            }
        }
    }
    // The run is only worth its name if both outcomes happen in quantity.
    assert!(done > 3000 && recovered > 100, "{done} {recovered}");
}

#[test]
fn arbitrary_events_never_panic_and_never_overrun() {
    // Not vectors: well-formed blocks with random PCB and length, raw bytes, and caller events in any order, with
    // short command and transmit buffers.
    let mut r = Rng(0x7816_3000_0002);
    for _ in 0..3000 {
        let edc = if r.below(2) == 0 { Edc::Lrc } else { Edc::Crc };
        let mut card = T1Card::new(Params {
            ifsc: [1, 32, 254][r.below(3)],
            edc,
            ..Params::DEFAULT
        })
        .unwrap();
        let size = [0, 3, 40, 600][r.below(4)];
        let mut cmd = vec![0u8; size];
        let response = payload(r.below(600), 1);
        for _ in 0..200 {
            let mut tx = vec![0u8; [4, 40, 259, 259, 259][r.below(5)]];
            let pcb = [
                0x00, 0x20, 0x40, 0x60, 0x80, 0x90, 0x81, 0x92, 0xC0, 0xC1, 0xC2, 0xC3, 0xE0, 0xE1,
                0xE2, 0xE3,
            ][r.below(16)];
            let len = match pcb {
                0x00..=0x60 => r.below(255),
                0xC1 | 0xC3 | 0xE1 | 0xE3 => 1,
                _ => 0,
            };
            let mut block = vec![r.byte(), pcb, u8::try_from(len).unwrap()];
            block.extend((0..len).map(|_| [0x00, 0x01, 0x10, 0xFE, 0xFF][r.below(5)]));
            match edc {
                Edc::Lrc => block.push(block.iter().fold(0, |a, b| a ^ b)),
                Edc::Crc => block.extend(crc16(&block).to_le_bytes()),
            }
            let raw: Vec<u8> = (0..r.below(12)).map(|_| r.byte()).collect();
            let event = match r.below(12) {
                0 => CardEvent::Corrupt,
                1 => CardEvent::Received(&raw),
                2 => CardEvent::Respond,
                3 => CardEvent::RequestWtx(r.byte()),
                _ => CardEvent::Received(&block),
            };
            let at = r.below(response.len() + 1);
            let resp = if r.below(10) == 0 {
                &response[..at]
            } else {
                &response[..]
            };
            match card.step(event, resp, &mut tx, &mut cmd) {
                Ok(CardStep::Send { len, .. }) => assert!(len <= tx.len()),
                Ok(CardStep::Command { len }) => assert!(len <= cmd.len()),
                Ok(CardStep::Wait | CardStep::Aborted) | Err(_) => {}
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one driver loop: card, channel and engine in turn
fn a_noisy_line_with_aborts_and_ifs_requests_always_ends() {
    // Not vectors: as above, with either side aborting chains and the card offering a new IFSC. Every transaction
    // ends within a bound; what is delivered is what was sent.
    let mut r = Rng(0x7816_3000_0003);
    let (mut done, mut aborted, mut offered) = (0, 0, 0);
    for run in 0..3000 {
        let params = Params {
            ifsc: [4, 32, 254][r.below(3)],
            ..Params::DEFAULT
        };
        let noise = [0, 5, 20][r.below(3)];
        let mut dev = T1Engine::new(params, 0).unwrap();
        let mut card = T1Card::new(params).unwrap();
        card.set_chain_turns(run % 2 == 0);
        let (mut dtx, mut ctx) = ([0u8; 259], [0u8; 259]);
        let (mut cmd, mut out) = ([0u8; 700], [0u8; 700]);
        for exchange in 0..4 {
            let command = payload(1 + r.below(100), r.byte());
            let response = payload(r.below(200), r.byte());
            let mut step = dev.step(&command, Event::Start, &mut dtx, &mut out);
            let mut working = false;
            let mut turns = 0;
            loop {
                turns += 1;
                assert!(turns < 4000, "run {run}/{exchange} does not end");
                if r.below(30) == 0 {
                    let _ = dev.request_abort();
                }
                let len = match step {
                    Ok(Step::Send { len, .. }) => len,
                    Ok(Step::Done { len }) => {
                        assert_eq!(&out[..len], response, "run {run}/{exchange}");
                        done += 1;
                        break;
                    }
                    Ok(Step::WarmReset) => break,
                    Err(T1Error::Aborted) => {
                        aborted += 1;
                        break;
                    }
                    Err(T1Error::Resynchronised) => {
                        working = false;
                        step = dev.step(&command, Event::Start, &mut dtx, &mut out);
                        continue;
                    }
                    Err(e) => panic!("engine, run {run}/{exchange}: {e:?}"),
                };
                if r.below(30) == 0 {
                    let _ = card.request_abort();
                }
                let mut got = None;
                if let Some(block) = channel(&mut r, noise, dtx[..len].to_vec()) {
                    got = Some(
                        card.step(CardEvent::Received(&block), &response, &mut ctx, &mut cmd)
                            .unwrap(),
                    );
                }
                if let Some(CardStep::Send { drops_command, .. }) = got {
                    if drops_command {
                        working = false;
                    }
                }
                if let Some(CardStep::Command { len }) = got {
                    assert_eq!(&cmd[..len], command, "run {run}/{exchange}");
                    working = true;
                    got = Some(CardStep::Wait);
                    if r.below(4) == 0 {
                        let ifs = u8::try_from(1 + r.below(254)).unwrap();
                        offered += 1;
                        got = Some(
                            card.step(CardEvent::RequestIfs(ifs), &[], &mut ctx, &mut cmd)
                                .unwrap(),
                        );
                    }
                }
                if got == Some(CardStep::Wait) && card.chain_turn().is_some() {
                    // sometimes ask in the turn (refused while a request is out), otherwise send the held block
                    let ask = match r.below(8) {
                        0 => CardEvent::RequestIfs(32),
                        1 => CardEvent::RequestWtx(2),
                        _ => CardEvent::Respond,
                    };
                    match card.step(ask, &response, &mut ctx, &mut cmd) {
                        Ok(sent) => got = Some(sent),
                        Err(T1Error::Busy | T1Error::NoTransaction) => {}
                        Err(e) => panic!("card turn, run {run}/{exchange}: {e:?}"),
                    }
                }
                if got == Some(CardStep::Aborted) {
                    working = true;
                    got = Some(CardStep::Wait);
                }
                if working && matches!(got, Some(CardStep::Wait)) {
                    match card.step(CardEvent::Respond, &response, &mut ctx, &mut cmd) {
                        Ok(sent) => {
                            got = Some(sent);
                            working = false;
                        }
                        Err(T1Error::Busy) => {}
                        Err(e) => panic!("card, run {run}/{exchange}: {e:?}"),
                    }
                }
                let reply = match got {
                    Some(CardStep::Send { len, .. }) => channel(&mut r, noise, ctx[..len].to_vec()),
                    _ => None,
                };
                let event = reply.as_deref().map_or(Event::Timeout, Event::Received);
                step = dev.step(&command, event, &mut dtx, &mut out);
            }
            if matches!(step, Ok(Step::WarmReset)) {
                break;
            }
        }
    }
    assert!(
        done > 3000 && aborted > 300 && offered > 300,
        "{done} {aborted} {offered}"
    );
}

// --- the caller's turn between the blocks of a chain (rules 3 and 4) -----------------------------

/// A card with turns on that has taken the first piece, `11`, of a chained command.
fn turn_in_a_command() -> Harness {
    let mut c = Harness::new();
    c.card.set_chain_turns(true);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x20, 0x01, 0x11])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(
        c.card.chain_turn(),
        Some(ChainTurn::Command { received: 1 })
    );
    c
}

#[test]
fn without_opting_in_the_card_answers_inside_a_chain_at_once() {
    let mut c = Harness::new();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x20, 0x01, 0x11])),
        blk(&[0x00, 0x90, 0x00])
    );
    assert_eq!(c.card.chain_turn(), None);
}

#[test]
fn a_turn_in_a_chained_command_is_given_back_with_the_r_block() {
    let mut c = turn_in_a_command();
    assert_eq!(c.sent(CardEvent::Respond, &[]), blk(&[0x00, 0x90, 0x00]));
    assert_eq!(c.card.chain_turn(), None);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x40, 0x01, 0x22])), &[])
            .unwrap(),
        CardStep::Command { len: 2 }
    );
    assert_eq!(c.cmd[..2], [0x11, 0x22]);
}

#[test]
fn a_waiting_time_extension_between_the_blocks_of_a_chained_command() {
    // rule 3, constructed: I(0,1), S(WTX request), S(WTX response), then the R(1) that was held.
    let mut c = turn_in_a_command();
    assert_eq!(
        c.sent(CardEvent::RequestWtx(2), &[]),
        blk(&[0x00, 0xC3, 0x01, 0x02])
    );
    assert_eq!(c.ev(CardEvent::Respond, &[]), Err(T1Error::Busy));
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE3, 0x01, 0x02])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(
        c.card.chain_turn(),
        Some(ChainTurn::Command { received: 1 })
    );
    assert_eq!(c.sent(CardEvent::Respond, &[]), blk(&[0x00, 0x90, 0x00]));
}

#[test]
fn an_ifs_request_between_the_blocks_of_a_chained_command() {
    // rule 4, constructed: the new IFSC holds for the next piece of the same chain.
    let mut c = turn_in_a_command();
    assert_eq!(
        c.sent(CardEvent::RequestIfs(0x40), &[]),
        blk(&[0x00, 0xC1, 0x01, 0x40])
    );
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE1, 0x01, 0x40])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.sent(CardEvent::Respond, &[]), blk(&[0x00, 0x90, 0x00]));
    let mut big = vec![0x00, 0x40, 0x40];
    big.extend(payload(0x40, 0));
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&big)), &[]).unwrap(),
        CardStep::Command { len: 0x41 }
    );
}

#[test]
fn a_turn_in_a_chained_response_takes_an_ifs_request_but_no_wtx() {
    // rule 4. Rule 3 speaks of processing a received I-block, and what was received here is an R-block.
    let long = payload(70, 0);
    let mut c = working();
    c.card.set_chain_turns(true);
    let first = c.sent(CardEvent::Respond, &long);
    assert_eq!(first[1..3], [0x20, 32]);
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &long)
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.card.chain_turn(), Some(ChainTurn::Response { sent: 32 }));
    assert_eq!(
        c.ev(CardEvent::RequestWtx(2), &long),
        Err(T1Error::NoTransaction)
    );
    assert_eq!(
        c.sent(CardEvent::RequestIfs(0x40), &long),
        blk(&[0x00, 0xC1, 0x01, 0x40])
    );
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0xE1, 0x01, 0x40])), &long)
            .unwrap(),
        CardStep::Wait
    );
    let second = c.sent(CardEvent::Respond, &long);
    assert_eq!(second[1..3], [0x60, 32]);
    assert_eq!(second[3..35], long[32..64]);
}

#[test]
fn a_time_out_r_block_during_a_turn_is_not_answered() {
    let mut c = turn_in_a_command();
    assert_eq!(
        c.ev(CardEvent::Received(&blk(&[0x00, 0x82, 0x00])), &[])
            .unwrap(),
        CardStep::Wait
    );
    assert_eq!(c.sent(CardEvent::Respond, &[]), blk(&[0x00, 0x90, 0x00]));
}

#[test]
fn an_abort_can_be_asked_during_a_turn() {
    // rule 9: the card's next transmission is S(ABORT request), in either direction.
    let mut c = turn_in_a_command();
    c.card.request_abort().unwrap();
    assert_eq!(c.sent(CardEvent::Respond, &[]), blk(&[0x00, 0xC2, 0x00]));

    let long = payload(40, 0);
    let mut c = working();
    c.card.set_chain_turns(true);
    c.sent(CardEvent::Respond, &long);
    c.ev(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &long)
        .unwrap();
    c.card.request_abort().unwrap();
    assert_eq!(c.sent(CardEvent::Respond, &long), blk(&[0x00, 0xC2, 0x00]));
}

#[test]
fn an_abort_asked_before_the_block_arrives_is_sent_without_a_turn() {
    let mut c = turn_in_a_command();
    c.sent(CardEvent::Respond, &[]);
    c.card.request_abort().unwrap();
    assert_eq!(
        c.recv(&blk(&[0x00, 0x60, 0x01, 0x22])),
        blk(&[0x00, 0xC2, 0x00])
    );
}

#[test]
fn a_resynchronisation_or_an_abort_of_the_engine_ends_the_turn() {
    for (request, reply) in [(0xC0, 0xE0), (0xC2, 0xE2)] {
        let mut c = turn_in_a_command();
        assert_eq!(
            c.recv(&blk(&[0x00, request, 0x00])),
            blk(&[0x00, reply, 0x00])
        );
        assert_eq!(c.card.chain_turn(), None);
        assert_eq!(c.ev(CardEvent::Respond, &[]), Err(T1Error::NoTransaction));
    }
}

#[test]
fn the_engine_and_a_card_with_turns_exchange_chains_with_requests_between_blocks() {
    let (command, response) = (payload(100, 1), payload(200, 2));
    let mut p = Pair::new();
    p.card.card.set_chain_turns(true);
    let mut step = p.dev(&command, Event::Start).unwrap();
    let (mut turns, mut waits, mut asked, mut blocks) = (0, 0, None, 0);
    let got = loop {
        blocks += 1;
        assert!(blocks < 100, "does not end");
        let (len, mult) = match step {
            Step::Send {
                len,
                bwt_multiplier,
            } => (len, bwt_multiplier),
            Step::Done { len } => break p.dout[..len].to_vec(),
            other @ Step::WarmReset => panic!("unexpected {other:?}"),
        };
        waits += u32::from(mult > 1);
        let block = p.dtx[..len].to_vec();
        let mut c = p.card.ev(CardEvent::Received(&block), &response).unwrap();
        if let CardStep::Command { len } = c {
            assert_eq!(p.card.cmd[..len], command[..]);
            c = p.card.ev(CardEvent::Respond, &response).unwrap();
        } else if c == CardStep::Wait {
            // one request per turn; the S(response) to it leaves the turn with the card, which then sends
            let turn = p.card.card.chain_turn();
            let ask = match turn {
                Some(t) if asked != Some(t) => {
                    (asked, turns) = (turn, turns + 1);
                    if matches!(t, ChainTurn::Command { .. }) && turns == 1 {
                        CardEvent::RequestWtx(3)
                    } else {
                        CardEvent::RequestIfs(32)
                    }
                }
                _ => CardEvent::Respond,
            };
            c = p.card.ev(ask, &response).unwrap();
        }
        let CardStep::Send { len, .. } = c else {
            panic!("card: {c:?}")
        };
        let reply = p.card.tx[..len].to_vec();
        step = p.dev(&command, Event::Received(&reply)).unwrap();
    };
    assert_eq!(got, response);
    // 100 bytes at 32 per block are three acknowledged pieces, 200 bytes six
    assert_eq!((turns, waits), (9, 1));
}

#[test]
fn an_abort_asked_before_a_response_is_acknowledged_is_sent_without_a_turn() {
    // rule 9, constructed.
    let long = payload(40, 0);
    let mut c = working();
    c.card.set_chain_turns(true);
    c.sent(CardEvent::Respond, &long);
    c.card.request_abort().unwrap();
    assert_eq!(
        c.sent(CardEvent::Received(&blk(&[0x00, 0x90, 0x00])), &long),
        blk(&[0x00, 0xC2, 0x00])
    );
}
