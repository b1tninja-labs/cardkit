//! The T=1 interface-device state machine against ISO/IEC 7816-3:2006 §11.6 and §12.3.
//!
//! The standard's Annex A shows its scenarios as figures without byte values, so every exchange here is
//! `constructed`: the blocks are written out as literals (`blk` appends the exclusive-or of §11.3.4, computed
//! by this file, not by the crate), and each test names the rule of §11.6 it exercises.

use apdu_core::t1::{Edc, Params};
use apdu_exchange::t1::{Event, Step, T1Engine, T1Error};

/// A block from NAD..INF with its LRC appended (§11.3.4: exclusive-or of all bytes is 00).
fn blk(body: &[u8]) -> Vec<u8> {
    let mut v = body.to_vec();
    v.push(body.iter().fold(0, |a, b| a ^ b));
    v
}

struct Link {
    eng: T1Engine,
    tx: [u8; 258],
    out: [u8; 600],
}

impl Link {
    fn new() -> Self {
        Self::with(Params::DEFAULT)
    }

    fn with(params: Params) -> Self {
        Self {
            eng: T1Engine::new(params, 0).unwrap(),
            tx: [0; 258],
            out: [0; 600],
        }
    }

    fn ev(&mut self, cmd: &[u8], event: Event<'_>) -> Result<Step, T1Error> {
        self.eng.step(cmd, event, &mut self.tx, &mut self.out)
    }

    /// The step must be a send; returns the block and the BWT multiplier.
    fn sent(&mut self, cmd: &[u8], event: Event<'_>) -> (Vec<u8>, u8) {
        match self.ev(cmd, event).unwrap() {
            Step::Send {
                len,
                bwt_multiplier,
            } => (self.tx[..len].to_vec(), bwt_multiplier),
            other => panic!("expected a block to send, got {other:?}"),
        }
    }

    fn block(&mut self, cmd: &[u8], event: Event<'_>) -> Vec<u8> {
        self.sent(cmd, event).0
    }

    fn done(&mut self, cmd: &[u8], event: Event<'_>) -> Vec<u8> {
        match self.ev(cmd, event).unwrap() {
            Step::Done { len } => self.out[..len].to_vec(),
            other => panic!("expected Done, got {other:?}"),
        }
    }
}

/// FCS of `00 00 02 90 00` and of `00 81 00`, low byte first (constructed, see the test that uses them).
const CRC_REPLY: [u8; 2] = [0x92, 0x63];
const CRC_R: [u8; 2] = [0xD8, 0x53];

const SELECT: [u8; 4] = [0x00, 0xA4, 0x04, 0x00];

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

// --- error-free operation (§11.6.2) ---------------------------------------------------------

#[test]
fn a_short_command_is_one_i_block_and_the_reply_is_the_response_apdu() {
    // §12.3.2 case 1: the APDU is the information field unchanged. Rule 1: first block I(0, M).
    let mut l = Link::new();
    assert_eq!(
        l.block(&SELECT, Event::Start),
        [0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00, 0xA4]
    );
    // rule 2.1: I(0,0) is acknowledged by I(0, M) carrying the response
    let reply = blk(&[0x00, 0x00, 0x02, 0x90, 0x00]);
    assert_eq!(l.done(&SELECT, Event::Received(&reply)), [0x90, 0x00]);
}

#[test]
fn send_sequence_numbers_alternate_over_exchanges_and_count_each_side_on_its_own() {
    // §11.6.2.1: "N(S) is counted modulo 2 ... the value alternates after transmitting each I-block"
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.done(&SELECT, Event::Received(&blk(&[0, 0x00, 1, 0xAA])));
    // second exchange: ours is I(1,0), the card's is I(1,0)
    let b = l.block(&SELECT, Event::Start);
    assert_eq!(b, blk(&[0x00, 0x40, 0x04, 0x00, 0xA4, 0x04, 0x00]));
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0, 0x40, 1, 0xBB]))),
        [0xBB]
    );
    // third: back to I(0,0)
    let b = l.block(&SELECT, Event::Start);
    assert_eq!(b[1], 0x00);
}

#[test]
fn a_command_longer_than_ifsc_is_chained_with_r_blocks_between() {
    // §11.6.2.2 and rule 5: default IFSC 32; 70 bytes go as 32 + 32 + 6, N(S) 0, 1, 0, M 1, 1, 0.
    let cmd = payload(70);
    let mut l = Link::new();
    let b1 = l.block(&cmd, Event::Start);
    assert_eq!(&b1[..3], [0x00, 0x20, 32]); // I(0,1)
    assert_eq!(&b1[3..35], &cmd[..32]);
    // rule 2.2: the card acknowledges with R(N(R)) where N(R) is not N(S): R(1)
    let b2 = l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00])));
    assert_eq!(&b2[..3], [0x00, 0x60, 32]); // I(1,1)
    assert_eq!(&b2[3..35], &cmd[32..64]);
    let b3 = l.block(&cmd, Event::Received(&blk(&[0x00, 0x80, 0x00]))); // R(0)
    assert_eq!(&b3[..3], [0x00, 0x00, 6]); // I(0,0)
    assert_eq!(&b3[3..9], &cmd[64..70]);
    assert_eq!(
        l.done(&cmd, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn a_chain_uses_ifsc_from_the_atr() {
    // §11.4.2: the first TA for T=1 sets the initial IFSC
    let params = Params::from_bytes(Some(10), None, None).unwrap();
    let cmd = payload(25);
    let mut l = Link::with(params);
    assert_eq!(l.eng.ifsc(), 10);
    let b1 = l.block(&cmd, Event::Start);
    assert_eq!(&b1[..3], [0x00, 0x20, 10]);
    let b2 = l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00])));
    assert_eq!(&b2[..3], [0x00, 0x60, 10]);
    let b3 = l.block(&cmd, Event::Received(&blk(&[0x00, 0x80, 0x00])));
    assert_eq!(&b3[..3], [0x00, 0x00, 5]);
}

#[test]
fn a_command_of_exactly_ifsc_bytes_is_not_chained() {
    let cmd = payload(32);
    let mut l = Link::new();
    let b = l.block(&cmd, Event::Start);
    assert_eq!(&b[..3], [0x00, 0x00, 32]);
}

#[test]
fn a_chained_response_is_acknowledged_with_r_and_concatenated() {
    // §12.3.3: the response is "the concatenation of the information fields of successive I-blocks"
    // §11.6.2.2: on a more-data block the receiver sends R(N(R)), N(R) = N(S) of the expected block
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let r1 = l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 2, 1, 2]))); // I(0,1)
    assert_eq!(r1, [0x00, 0x90, 0x00, 0x90]); // R(1)
    let r2 = l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 2, 3, 4]))); // I(1,1)
    assert_eq!(r2, [0x00, 0x80, 0x00, 0x80]); // R(0)
    let all = l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))); // I(0,0)
    assert_eq!(all, [1, 2, 3, 4, 0x90, 0x00]);
}

#[test]
fn an_empty_i_block_may_sit_inside_a_chain() {
    // §11.6.2.2 note: "I-blocks with LEN = '00' may be used within a chain"
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 7]))); // I(0,1)
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 0]))); // I(1,1) empty
    let all = l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00])));
    assert_eq!(all, [7, 0x90, 0x00]);
}

// --- waiting time extension, IFS, abort (§11.6.2.3 rules 3, 4, 9) ------------------------------

#[test]
fn a_wtx_request_is_answered_with_the_same_inf_and_a_longer_wait() {
    let mut l = Link::new();
    let (_, m) = l.sent(&SELECT, Event::Start);
    assert_eq!(m, 1);
    // S(WTX request) INF 03 -> S(WTX response) INF 03, wait 3 x BWT
    let (b, m) = l.sent(&SELECT, Event::Received(&blk(&[0x00, 0xC3, 0x01, 0x03])));
    assert_eq!(b, [0x00, 0xE3, 0x01, 0x03, 0xE1]);
    assert_eq!(m, 3);
    // the card may extend again, then answers
    let (b, m) = l.sent(&SELECT, Event::Received(&blk(&[0x00, 0xC3, 0x01, 0x02])));
    assert_eq!((b, m), (vec![0x00, 0xE3, 0x01, 0x02, 0xE0], 2));
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
    // the multiplier does not leak into the next exchange
    let (_, m) = l.sent(&SELECT, Event::Start);
    assert_eq!(m, 1);
}

#[test]
fn a_wtx_multiplier_of_00_is_answered_with_00_and_a_wait_of_zero() {
    // rule 3: "INF conveys one byte encoding an integer multiplier of the BWT value" and the response carries
    // "the same INF"; the standard gives no range, so 00 is echoed unchecked and reported as a multiplier of 0
    // (CRATE POLICY: the caller decides what a wait of zero BWT means). The exchange then goes on.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let (b, m) = l.sent(&SELECT, Event::Received(&blk(&[0x00, 0xC3, 0x01, 0x00])));
    assert_eq!(b, [0x00, 0xE3, 0x01, 0x00, 0xE2]);
    assert_eq!(m, 0);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn a_wtx_during_a_chain_does_not_lose_the_chain() {
    let cmd = payload(40);
    let mut l = Link::new();
    l.block(&cmd, Event::Start); // I(0,1) 32 bytes
    l.block(&cmd, Event::Received(&blk(&[0x00, 0xC3, 0x01, 0x01]))); // S(WTX)
    let b = l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00]))); // then R(1)
    assert_eq!(&b[..3], [0x00, 0x40, 8]); // I(1,0) with the last 8 bytes
    assert_eq!(&b[3..11], &cmd[32..]);
}

#[test]
fn the_card_s_ifs_request_changes_ifsc_and_the_next_chunk() {
    // rule 4: "The card transmits S(IFS request) to indicate a new IFSC it can support. The interface device
    // shall acknowledge by S(IFS response) with the same INF."
    let cmd = payload(40);
    let mut l = Link::new();
    l.block(&cmd, Event::Start); // I(0,1), 32 bytes
    let b = l.block(&cmd, Event::Received(&blk(&[0x00, 0xC1, 0x01, 0x04])));
    assert_eq!(b, [0x00, 0xE1, 0x01, 0x04, 0xE4]);
    assert_eq!(l.eng.ifsc(), 4);
    // R(1) acknowledges the 32 bytes already sent; the rest (8 bytes) now goes in pieces of 4
    let b = l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00])));
    assert_eq!(&b[..3], [0x00, 0x60, 4]); // I(1,1)
    assert_eq!(&b[3..7], &cmd[32..36]);
}

#[test]
fn a_reserved_ifs_value_from_the_card_is_not_taken() {
    // §11.4.2: IFS `00` and `FF` are reserved
    for bad in [0x00u8, 0xFF] {
        let mut l = Link::new();
        l.block(&SELECT, Event::Start);
        let b = l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC1, 0x01, bad])));
        assert_eq!(
            b,
            [0x00, 0x82, 0x00, 0x82],
            "treated as an invalid block: R(0), other error"
        );
        assert_eq!(l.eng.ifsc(), 32);
    }
}

#[test]
fn the_interface_device_s_ifs_request_sets_ifsd_when_answered() {
    // rule 4: "The interface device transmits S(IFS request) to indicate a new IFSD it can support. The card
    // shall acknowledge by S(IFS response) with the same INF."
    let mut l = Link::new();
    assert_eq!(l.eng.ifsd(), 32);
    assert_eq!(
        l.block(&[], Event::StartIfsRequest(0xFE)),
        [0x00, 0xC1, 0x01, 0xFE, 0x3E]
    );
    assert_eq!(l.eng.ifsd(), 32, "not yet: the card has not answered");
    let reply = blk(&[0x00, 0xE1, 0x01, 0xFE]);
    assert_eq!(l.done(&[], Event::Received(&reply)), Vec::<u8>::new());
    assert_eq!(l.eng.ifsd(), 254);
}

#[test]
fn an_s_ifs_response_with_a_different_inf_does_not_set_ifsd_and_the_request_is_repeated() {
    // rule 7.3: "the received response is not S(… response)" -> S(… request) is retransmitted
    let mut l = Link::new();
    let first = l.block(&[], Event::StartIfsRequest(0x80));
    let again = l.block(&[], Event::Received(&blk(&[0x00, 0xE1, 0x01, 0x40])));
    assert_eq!(again, first);
    assert_eq!(l.eng.ifsd(), 32);
}

#[test]
fn ifsd_bounds_the_card_s_information_fields() {
    // §11.6.3.1: an invalid LEN includes "incompatibility with ... IFSD". Default IFSD is 32.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let mut too_long = vec![0x00, 0x00, 33];
    too_long.extend(payload(33));
    let b = l.block(&SELECT, Event::Received(&blk(&too_long)));
    assert_eq!(b, [0x00, 0x82, 0x00, 0x82]);
    // after the interface device raised IFSD, 33 is fine
    let mut l = Link::new();
    l.block(&[], Event::StartIfsRequest(0xFE));
    l.done(&[], Event::Received(&blk(&[0x00, 0xE1, 0x01, 0xFE])));
    l.block(&SELECT, Event::Start);
    let all = l.done(&SELECT, Event::Received(&blk(&too_long)));
    assert_eq!(all.len(), 33);
}

#[test]
fn ifsd_also_bounds_the_later_blocks_of_a_chained_response() {
    // the same rule on the second block of a chain, not only on the first
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 1]))); // I(0,1), R(1) sent
    let mut too_long = vec![0x00, 0x40, 33]; // I(1,0), 33 bytes against IFSD 32
    too_long.extend(payload(33));
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&too_long))),
        [0x00, 0x90, 0x00, 0x90] // rule 7.2: the R-block is sent again
    );
}

#[test]
fn an_abort_request_from_the_card_is_answered_and_ends_the_transaction() {
    // Annex A scenario 26 (rule 9), constructed bytes: the card aborts its own chained response and carries on
    // with I(1,0), which ends the transaction; no resynchronisation follows.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start); // I(0,0)
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9]))); // I(0,1), R(1) sent
    let b = l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC2, 0x00])));
    assert_eq!(b, [0x00, 0xE2, 0x00, 0xE2]);
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0x40, 2, 0x6F, 0x00]))),
        Err(T1Error::Aborted)
    );
    // N(S) of both sides carries on: our next command is I(1,0), the card's answer I(0,0)
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn the_card_s_abort_of_our_chain_ends_with_its_r_block() {
    // Annex A scenario 27, constructed bytes: the card aborts the chain it is receiving, then R(0) gives back the
    // right to transmit; our next I-block is I(0,_). An R(1) does not do it (rule 7.3: after S(… response) an
    // invalid block is answered with an R-block).
    let cmd = payload(70);
    let mut l = Link::new();
    l.block(&cmd, Event::Start); // I(0,1)
    l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00]))); // R(1) -> I(1,1)
    let b = l.block(&cmd, Event::Received(&blk(&[0x00, 0xC2, 0x00])));
    assert_eq!(b, blk(&[0x00, 0xE2, 0x00]));
    assert_eq!(
        l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00]))),
        blk(&[0x00, 0x82, 0x00])
    );
    assert_eq!(
        l.ev(&cmd, Event::Received(&blk(&[0x00, 0x80, 0x00]))),
        Err(T1Error::Aborted)
    );
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x00]);
}

#[test]
fn an_r_block_after_the_card_aborted_its_own_chain_ends_the_transaction() {
    // rule 9: "after what an R-block may be transmitted". N(R) is 1, the N(S) of our next I-block.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC2, 0x00])));
    // R(1) with an error code is the card's complaint about a block of ours, not the right to transmit
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x91, 0x00]))),
        blk(&[0x00, 0x92, 0x00])
    );
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0x90, 0x00]))),
        Err(T1Error::Aborted)
    );
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
}

#[test]
fn a_chain_sent_after_the_card_s_abort_is_acknowledged_and_discarded() {
    // §11.6.2.2: a chained I-block is acknowledged with R(N(R)); the transaction ends on the block with M = 0.
    // Constructed: the card's I(1,1) and I(0,0) after it aborted.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC2, 0x00])));
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 1, 7]))),
        blk(&[0x00, 0x80, 0x00])
    );
    // a repeated N(S) is not taken
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 1, 7]))),
        blk(&[0x00, 0x80, 0x00])
    );
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 8]))),
        Err(T1Error::Aborted)
    );
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
}

#[test]
fn a_repeated_s_abort_request_is_answered_again_without_using_another_n_s() {
    // rule 7.3: the card did not get our response and sends the request again.
    let cmd = payload(70);
    let mut l = Link::new();
    l.block(&cmd, Event::Start);
    l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00])));
    for _ in 0..2 {
        assert_eq!(
            l.block(&cmd, Event::Received(&blk(&[0x00, 0xC2, 0x00]))),
            blk(&[0x00, 0xE2, 0x00])
        );
    }
    assert_eq!(
        l.ev(&cmd, Event::Received(&blk(&[0x00, 0x80, 0x00]))),
        Err(T1Error::Aborted)
    );
}

#[test]
fn a_start_event_while_the_abort_is_open_is_refused_and_silence_ends_in_resynch() {
    // The transaction stays open after S(ABORT response): a start event is `Busy`. A card that then says nothing
    // meets rule 7.3 (R-block) and, after three failures, rule 7.4.2 (S(RESYNCH request)).
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC2, 0x00])));
    for start in [
        Event::Start,
        Event::StartResynch,
        Event::StartIfsRequest(0x20),
    ] {
        assert_eq!(l.ev(&SELECT, start), Err(T1Error::Busy), "{start:?}");
    }
    let r = blk(&[0x00, 0x92, 0x00]); // R(1), "other errors"
    assert_eq!(l.block(&SELECT, Event::Timeout), r);
    assert_eq!(l.block(&SELECT, Event::Timeout), r);
    assert_eq!(l.block(&SELECT, Event::Timeout), blk(&[0x00, 0xC0, 0x00]));
}

#[test]
fn the_interface_device_aborts_a_chained_response_with_s_abort_request() {
    // rule 9: either the transmitter or the receiver of a chain may send S(ABORT request), answered by
    // S(ABORT response). Here we receive a chain: in place of R(1) we send S(ABORT request) (constructed).
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.eng.request_abort().unwrap();
    let b = l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9]))); // I(0,1)
    assert_eq!(b, [0x00, 0xC2, 0x00, 0xC2]); // S(ABORT request): no INF, §11.3.3
    // the card answers S(ABORT response); the transaction ends and the numbers are in doubt
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0xE2, 0x00]))),
        Err(T1Error::Aborted)
    );
    // Annex A scenarios 25 and 28: no R-block and no resynchronisation; the next command is the next I-block.
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
}

#[test]
fn after_our_abort_of_our_own_chain_the_next_block_is_the_next_i_block() {
    // Annex A scenario 25, constructed bytes: I(0,1), R(1), S(ABORT request), S(ABORT response), I(1,0), I(0,0).
    let cmd = payload(70);
    let mut l = Link::new();
    l.block(&cmd, Event::Start);
    l.eng.request_abort().unwrap();
    l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00])));
    assert_eq!(
        l.ev(&cmd, Event::Received(&blk(&[0x00, 0xE2, 0x00]))),
        Err(T1Error::Aborted)
    );
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn after_our_abort_of_the_card_s_chain_the_next_block_is_the_next_i_block() {
    // Annex A scenario 28, constructed bytes: I(0,0), I(0,1), R(1), I(1,1), S(ABORT request),
    // S(ABORT response), I(1,0).
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    l.eng.request_abort().unwrap();
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 1, 8]))),
        blk(&[0x00, 0xC2, 0x00])
    );
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0xE2, 0x00]))),
        Err(T1Error::Aborted)
    );
    assert_eq!(l.block(&SELECT, Event::Start)[..2], [0x00, 0x40]);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn the_interface_device_aborts_a_chained_command_in_place_of_the_next_piece() {
    // rule 9, transmitter side: the 70-byte command would continue with I(1,1); S(ABORT request) goes instead.
    let cmd = payload(70);
    let mut l = Link::new();
    l.block(&cmd, Event::Start);
    l.eng.request_abort().unwrap();
    let b = l.block(&cmd, Event::Received(&blk(&[0x00, 0x90, 0x00]))); // R(1)
    assert_eq!(b, [0x00, 0xC2, 0x00, 0xC2]);
    assert_eq!(
        l.ev(&cmd, Event::Received(&blk(&[0x00, 0xE2, 0x00]))),
        Err(T1Error::Aborted)
    );
}

#[test]
fn an_unanswered_s_abort_request_is_sent_again() {
    // rule 7.3: "When S(... request) was transmitted and ... a BWT time-out occurs, S(... request) is retransmitted"
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.eng.request_abort().unwrap();
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0xC2, 0x00, 0xC2]);
    // a block that is not S(ABORT response) is the same failure
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9]))),
        [0x00, 0xC2, 0x00, 0xC2]
    );
}

#[test]
fn a_card_s_request_while_our_abort_is_outstanding_is_not_its_answer() {
    // rule 7.3: only S(ABORT response) answers S(ABORT request); an S(WTX request) is not taken, the request repeats
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.eng.request_abort().unwrap();
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 9])));
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC3, 1, 1]))),
        [0x00, 0xC2, 0x00, 0xC2]
    );
}

#[test]
fn an_abort_request_needs_a_transaction_and_does_not_outlive_it() {
    let mut l = Link::new();
    assert_eq!(l.eng.request_abort(), Err(T1Error::NoTransaction));
    // an unchained exchange has no chain to abort: the request lapses and the response is delivered
    l.block(&SELECT, Event::Start);
    l.eng.request_abort().unwrap();
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0xAA]))),
        [0xAA]
    );
    // and it does not carry into the next command, which chains its response normally
    l.block(&SELECT, Event::Start);
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x60, 1, 9]))),
        blk(&[0x00, 0x80, 0x00]) // R(0): the next expected N(S) is 0 after I(1,1)
    );
}

// --- error handling (§11.6.3) -----------------------------------------------------------------

#[test]
fn a_bad_lrc_after_an_i_block_is_answered_with_r_n_r_and_the_edc_code() {
    // rule 7.1 and §11.3.2.2: R(N(R)) with `0001` for a redundancy code error. N(R) = N(S) expected = 0.
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let mut bad = blk(&[0x00, 0x00, 2, 0x90, 0x00]);
    *bad.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        l.block(&SELECT, Event::Received(&bad)),
        [0x00, 0x81, 0x00, 0x81]
    );
    // the card repeats its block; it is accepted and N(S) was not consumed by the bad one
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 2, 0x90, 0x00]))),
        [0x90, 0x00]
    );
}

#[test]
fn the_engine_runs_with_the_crc_epilogue() {
    // constructed: the CRC bytes are literals computed by a separate bitwise script from the algebra of
    // ISO/IEC 13239:2002 §4.2.5.2, low byte first; `reflected` below cross-checks them in this file.
    fn reflected(bytes: &[u8]) -> [u8; 2] {
        let mut reg = 0xFFFFu16;
        for b in bytes {
            reg ^= u16::from(*b);
            for _ in 0..8 {
                reg = if reg & 1 == 1 {
                    (reg >> 1) ^ 0x1021u16.reverse_bits()
                } else {
                    reg >> 1
                };
            }
        }
        (!reg).to_le_bytes()
    }
    let with_crc = |body: &[u8], crc: [u8; 2]| {
        assert_eq!(reflected(body), crc);
        let mut v = body.to_vec();
        v.extend(crc);
        v
    };
    let mut l = Link::with(Params {
        edc: Edc::Crc,
        ..Params::DEFAULT
    });
    assert_eq!(
        l.block(&SELECT, Event::Start),
        with_crc(&[0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00], [0xB6, 0xAA])
    );
    // a corrupted CRC is a redundancy code error: R(0) with `0001`, itself closed by a CRC
    let reply = with_crc(&[0x00, 0x00, 0x02, 0x90, 0x00], CRC_REPLY);
    let mut bad = reply.clone();
    bad[6] ^= 0x01;
    assert_eq!(
        l.block(&SELECT, Event::Received(&bad)),
        with_crc(&[0x00, 0x81, 0x00], CRC_R)
    );
    assert_eq!(l.done(&SELECT, Event::Received(&reply)), [0x90, 0x00]);
    // an LRC-closed block is not a CRC block: the length does not fit, so the answer is R(1) with `0010`
    let lrc_block = blk(&[0x00, 0x40, 0x02, 0x90, 0x00]);
    l.block(&SELECT, Event::Start);
    assert_eq!(
        l.block(&SELECT, Event::Received(&lrc_block)),
        with_crc(&[0x00, 0x92, 0x00], [0x21, 0xEC])
    );
}

#[test]
fn a_timeout_after_an_i_block_is_answered_with_r_and_the_other_error_code() {
    // rules 7.1 and 7.6: no block within BWT -> R(0) (here with `0010`, "other errors")
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x82, 0x00, 0x82]);
}

#[test]
fn a_character_parity_error_is_answered_with_the_edc_code() {
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(l.block(&SELECT, Event::Corrupt), [0x00, 0x81, 0x00, 0x81]);
}

#[test]
fn r_n_r_equal_to_our_ns_makes_us_send_the_i_block_again() {
    // §11.6.2.1: an I-block is acknowledged by an R-block "where N(R) is different from N(S)"; an R(N(R) = N(S))
    // therefore asks for it again (rule 7.5: the card answers an invalid first block with R(0)).
    let mut l = Link::new();
    let first = l.block(&SELECT, Event::Start);
    let again = l.block(&SELECT, Event::Received(&blk(&[0x00, 0x80, 0x00])));
    assert_eq!(again, first);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0x55]))),
        [0x55]
    );
}

#[test]
fn the_third_r_n_r_equal_to_our_ns_in_a_row_makes_s_resynch_request() {
    // §11.6.2.1: R(N(R) = N(S)) is no acknowledgment, so it is a failed attempt like any other; rule 7.4.2: two
    // further attempts, then S(RESYNCH request). The standard does not say that this R-block counts (CRATE
    // POLICY, a guard against a card that answers R(N(R) = N(S)) for ever).
    let mut l = Link::new();
    let first = l.block(&SELECT, Event::Start);
    let r = blk(&[0x00, 0x80, 0x00]); // R(0), N(S) of ours is 0
    assert_eq!(l.block(&SELECT, Event::Received(&r)), first);
    assert_eq!(l.block(&SELECT, Event::Received(&r)), first);
    assert_eq!(
        l.block(&SELECT, Event::Received(&r)),
        [0x00, 0xC0, 0x00, 0xC0]
    );
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0xE0, 0x00]))),
        Err(T1Error::Resynchronised)
    );
}

#[test]
fn the_third_r_n_r_equal_to_our_ns_in_succession_resynchronises_instead() {
    // the crate's reading (see the roadmap): an R(N(R) = N(S)) counts toward the limit of three, so a card
    // that only ever asks again is not answered with the I-block for ever
    let mut l = Link::new();
    let first = l.block(&SELECT, Event::Start);
    let ask = blk(&[0x00, 0x80, 0x00]);
    assert_eq!(l.block(&SELECT, Event::Received(&ask)), first);
    assert_eq!(l.block(&SELECT, Event::Received(&ask)), first);
    assert_eq!(
        l.block(&SELECT, Event::Received(&ask)),
        [0x00, 0xC0, 0x00, 0xC0]
    );
}

#[test]
fn a_repeated_r_block_is_sent_again_when_it_is_not_answered() {
    // rule 7.2: "When an R-block was transmitted and an invalid block is received or a BWT time-out occurs,
    // this R-block is retransmitted."
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let r = l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 1]))); // I(0,1) -> R(1)
    assert_eq!(r, [0x00, 0x90, 0x00, 0x90]);
    assert_eq!(l.block(&SELECT, Event::Timeout), r);
    // and a duplicate of the block that was already taken is not taken twice
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 1]))),
        r
    );
    let all = l.done(&SELECT, Event::Received(&blk(&[0x00, 0x40, 1, 2]))); // I(1,0)
    assert_eq!(all, [1, 2]);
}

#[test]
fn an_s_request_is_sent_again_when_it_is_not_answered() {
    // rule 7.3
    let mut l = Link::new();
    let req = l.block(&[], Event::StartIfsRequest(0x60));
    assert_eq!(l.block(&[], Event::Timeout), req);
    assert_eq!(
        l.block(&[], Event::Received(&blk(&[0x00, 0x82, 0x00]))),
        req
    );
}

#[test]
fn after_an_s_response_an_invalid_block_gets_an_r_block() {
    // rule 7.3: "When S(… response) was transmitted and an invalid block is received ..., an R-block is transmitted"
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC3, 0x01, 0x05])));
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x82, 0x00, 0x82]);
}

#[test]
fn a_block_with_the_wrong_send_sequence_number_is_not_taken() {
    // the card's first I-block must be N(S) = 0
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0x40, 1, 0x55]))),
        [0x00, 0x82, 0x00, 0x82]
    );
}

#[test]
fn a_block_from_another_logical_connection_is_not_taken() {
    // §11.3.2.1: SAD and DAD pair blocks into a logical connection; ours is (0,0), this one is (1,2)
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x21, 0x00, 1, 0x55]))),
        [0x00, 0x82, 0x00, 0x82]
    );
}

#[test]
fn node_addresses_are_swapped_in_the_cards_blocks() {
    // §11.3.2.1 note: blocks from the interface device with SAD x, DAD y and from the card with SAD y, DAD x
    // belong to the connection (x, y). Ours: SAD 1, DAD 2 -> NAD 0x21; the card answers with SAD 2, DAD 1 -> 0x12.
    let mut l = Link {
        eng: T1Engine::new(Params::DEFAULT, 0x21).unwrap(),
        tx: [0; 258],
        out: [0; 600],
    };
    assert_eq!(l.block(&SELECT, Event::Start)[0], 0x21);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x12, 0x00, 1, 0x55]))),
        [0x55]
    );
}

#[test]
fn three_failures_in_a_row_make_s_resynch_request_and_the_response_resets_the_protocol() {
    // rule 7.4.2: two further attempts, then S(RESYNCH request); rules 6.2, 6.3: S(RESYNCH response) and the
    // protocol is initiated again (N(S) = 0 both ways)
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0xAA]))); // both counters are now 1
    assert_eq!(l.block(&SELECT, Event::Start)[1], 0x40); // I(1,0)
    // failure 1 and 2: R(N(R) = 1) with `0010`
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x92, 0x00, 0x92]);
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x92, 0x00, 0x92]);
    // failure 3: S(RESYNCH request)
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0xC0, 0x00, 0xC0]);
    assert_eq!(
        l.ev(&SELECT, Event::Received(&blk(&[0x00, 0xE0, 0x00]))),
        Err(T1Error::Resynchronised)
    );
    // N(S) is 0 again on both sides, and the engine takes a new command
    let b = l.block(&SELECT, Event::Start);
    assert_eq!(b[1], 0x00);
    assert_eq!(
        l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0xAA]))),
        [0xAA]
    );
}

#[test]
fn resynchronisation_restores_the_initial_ifsc_and_ifsd() {
    // rule 6: S(RESYNCH request) initiates "resetting the communication parameters of the transmission
    // protocol to its initial values"
    let params = Params::from_bytes(Some(20), None, None).unwrap();
    let mut l = Link::with(params);
    l.block(&[], Event::StartIfsRequest(0xC8));
    l.done(&[], Event::Received(&blk(&[0x00, 0xE1, 0x01, 0xC8])));
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC1, 0x01, 0x08]))); // IFSC 8
    l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0xAA])));
    assert_eq!((l.eng.ifsc(), l.eng.ifsd()), (8, 200));
    assert_eq!(l.block(&[], Event::StartResynch), [0x00, 0xC0, 0x00, 0xC0]);
    assert_eq!(
        l.ev(&[], Event::Received(&blk(&[0x00, 0xE0, 0x00]))),
        Err(T1Error::Resynchronised)
    );
    assert_eq!((l.eng.ifsc(), l.eng.ifsd()), (20, 32));
}

#[test]
fn three_failed_resynch_requests_end_in_a_warm_reset() {
    // rule 6.4: three failures in succession -> warm reset or deactivation
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.done(&SELECT, Event::Received(&blk(&[0x00, 0x00, 1, 0xAA])));
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Timeout);
    l.block(&SELECT, Event::Timeout);
    let req = l.block(&SELECT, Event::Timeout); // 1st S(RESYNCH request)
    assert_eq!(l.block(&SELECT, Event::Timeout), req); // 2nd
    assert_eq!(l.block(&SELECT, Event::Corrupt), req); // 3rd
    assert_eq!(l.ev(&SELECT, Event::Timeout), Ok(Step::WarmReset));
    assert_eq!(l.ev(&SELECT, Event::Start), Err(T1Error::NeedsWarmReset));
}

#[test]
fn failing_at_the_start_of_the_protocol_goes_straight_to_a_warm_reset() {
    // rule 7.4.1: after failing to receive an error-free block at the start, two further attempts, then a warm
    // reset (no S(RESYNCH request): there is nothing to resynchronise yet)
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x82, 0x00, 0x82]);
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x82, 0x00, 0x82]);
    assert_eq!(l.ev(&SELECT, Event::Timeout), Ok(Step::WarmReset));
}

#[test]
fn a_good_block_clears_the_failure_count() {
    // "in succession": failures, a good block, then failures again start from zero
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    l.block(&SELECT, Event::Timeout);
    l.block(&SELECT, Event::Timeout);
    l.block(&SELECT, Event::Received(&blk(&[0x00, 0x20, 1, 1]))); // I(0,1): good, R(1) sent
    // two more failures are survived without a resynchronisation
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x90, 0x00, 0x90]);
    assert_eq!(l.block(&SELECT, Event::Timeout), [0x00, 0x90, 0x00, 0x90]);
}

#[test]
fn a_resynch_request_from_the_card_is_not_valid() {
    // rule 6: S(RESYNCH request) "may be transmitted only by the interface device"
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    assert_eq!(
        l.block(&SELECT, Event::Received(&blk(&[0x00, 0xC0, 0x00]))),
        [0x00, 0x82, 0x00, 0x82]
    );
}

// --- refusals ---------------------------------------------------------------------------------

#[test]
fn the_response_buffer_bounds_the_response_apdu() {
    let mut l = Link::new();
    l.block(&SELECT, Event::Start);
    let reply = blk(&[0x00, 0x00, 4, 1, 2, 3, 4]);
    let mut small = [0u8; 3];
    let r = l
        .eng
        .step(&SELECT, Event::Received(&reply), &mut l.tx, &mut small);
    assert_eq!(
        r,
        Err(T1Error::ResponseBufferTooSmall {
            needed: 4,
            available: 3
        })
    );
    assert_eq!(l.ev(&SELECT, Event::Start), Err(T1Error::NeedsResync));
}

#[test]
fn start_events_are_refused_while_busy_and_events_while_idle() {
    let mut l = Link::new();
    assert_eq!(l.ev(&SELECT, Event::Timeout), Err(T1Error::NoTransaction));
    assert_eq!(l.ev(&[], Event::Start), Err(T1Error::EmptyCommand));
    l.block(&SELECT, Event::Start);
    assert_eq!(l.ev(&SELECT, Event::Start), Err(T1Error::Busy));
    assert_eq!(
        l.ev(&SELECT, Event::StartIfsRequest(0x20)),
        Err(T1Error::Busy)
    );
    assert_eq!(l.ev(&SELECT, Event::StartResynch), Err(T1Error::Busy));
}

#[test]
fn ifs_00_and_ff_cannot_be_offered() {
    let mut l = Link::new();
    assert_eq!(
        l.ev(&[], Event::StartIfsRequest(0x00)),
        Err(T1Error::InvalidIfs(0x00))
    );
    assert_eq!(
        l.ev(&[], Event::StartIfsRequest(0xFF)),
        Err(T1Error::InvalidIfs(0xFF))
    );
}

#[test]
fn nad_ff_is_refused_at_construction() {
    assert!(matches!(
        T1Engine::new(Params::DEFAULT, 0xFF),
        Err(T1Error::InvalidNad)
    ));
    let crc = Params {
        edc: Edc::Crc,
        ..Params::DEFAULT
    };
    assert!(matches!(T1Engine::new(crc, 0xFF), Err(T1Error::InvalidNad)));
    assert!(T1Engine::new(crc, 0).is_ok());
}

#[test]
fn a_command_that_changes_between_steps_is_noticed() {
    let cmd = payload(40);
    let mut l = Link::new();
    l.block(&cmd, Event::Start);
    assert_eq!(
        l.ev(&cmd[..10], Event::Received(&blk(&[0x00, 0x90, 0x00]))),
        Err(T1Error::CommandChanged)
    );
}
