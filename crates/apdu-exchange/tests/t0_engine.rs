//! The T=0 interface-device engine against ISO/IEC 7816-3:2006 §10 (header, procedure bytes) and §12.2.2 to
//! §12.2.5 (the mapping of cases 1 to 4).
//!
//! The standard gives no byte-level example for T=0, so every exchange here is `constructed`: the card's
//! characters are written out as literals, and each test names the clause it exercises. The parity error
//! signal and character repetition of §7.3 are the driver's and are not simulated.

use apdu_core::{Command, StatusWord, get_response_for};
use apdu_exchange::t0::{Direction, Event, Procedure, Step, T0Engine, T0Error, Tpdu, classify};

struct Link {
    eng: T0Engine,
    tx: [u8; 260],
    out: [u8; 256],
}

impl Link {
    fn new() -> Self {
        Self {
            eng: T0Engine::new(),
            tx: [0; 260],
            out: [0; 256],
        }
    }

    fn ev(&mut self, t: &Tpdu<'_>, e: Event) -> Result<Step, T0Error> {
        self.eng.step(t, e, &mut self.tx, &mut self.out)
    }

    /// The step must be a send; returns the bytes.
    fn sent(&mut self, t: &Tpdu<'_>, e: Event) -> Vec<u8> {
        match self.ev(t, e).unwrap() {
            Step::Send { len } => self.tx[..len].to_vec(),
            other => panic!("expected a send, got {other:?}"),
        }
    }

    fn recv(&mut self, t: &Tpdu<'_>, e: Event) {
        assert_eq!(self.ev(t, e).unwrap(), Step::Receive);
    }

    fn done(&mut self, t: &Tpdu<'_>, e: Event) -> (Vec<u8>, StatusWord) {
        match self.ev(t, e).unwrap() {
            Step::Done { data_len, sw } => (self.out[..data_len].to_vec(), sw),
            other => panic!("expected Done, got {other:?}"),
        }
    }

    fn ch(b: u8) -> Event {
        Event::Character(b)
    }
}

// --- the mapping of cases 1 to 4 (§12.2.2 to §12.2.5) ---------------------------------------

#[test]
fn case_1_has_p3_zero_and_no_data_transfer() {
    // §12.2.2: "mapped onto the command TPDU with P3 = '00'"; §10.3.2: in an incoming transfer P3 = 00 is no data.
    let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0x01, 0x02)).unwrap();
    assert_eq!(t.header(), [0x00, 0x44, 0x01, 0x02, 0x00]);
    assert_eq!(t.direction(), Direction::Incoming);
    assert_eq!(t.outgoing_len(), 0);
    assert_eq!(t.ne(), None);
}

#[test]
fn case_2s_p3_is_the_le_byte_and_256_is_zero() {
    // §12.2.3: "mapped onto the command TPDU without any change" with P3 = C(5); '00' means 256.
    for (le, p3) in [(1u32, 0x01u8), (16, 0x10), (255, 0xFF), (256, 0x00)] {
        let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(le)).unwrap();
        assert_eq!(t.header(), [0x00, 0xB0, 0, 0, p3], "Le {le}");
        assert_eq!(t.direction(), Direction::Outgoing);
        assert_eq!(t.outgoing_len(), le as usize);
        assert_eq!(t.ne(), Some(le));
    }
}

#[test]
fn case_3s_p3_is_nc_up_to_255() {
    // §12.2.4: Nc 1 to 255, P3 = C(5).
    let data = [0xAB; 255];
    let t = Tpdu::from_command(&Command::new(0x00, 0xDA, 0, 0).with_data(&data)).unwrap();
    assert_eq!(t.header(), [0x00, 0xDA, 0, 0, 0xFF]);
    assert_eq!(t.direction(), Direction::Incoming);
    let t = Tpdu::from_command(&Command::new(0x00, 0xDA, 0, 0).with_data(&data[..7])).unwrap();
    assert_eq!(t.p3(), 7);
}

#[test]
fn case_4s_cuts_off_le_and_keeps_it_for_the_get_response() {
    // §12.2.5: "mapped onto the command TPDU by cutting off the Le field"; P3 = C(5); incoming.
    let t = Tpdu::from_command(
        &Command::new(0x00, 0x88, 0, 0)
            .with_data(&[1, 2, 3])
            .with_le(256),
    )
    .unwrap();
    assert_eq!(t.header(), [0x00, 0x88, 0, 0, 3]);
    assert_eq!(t.direction(), Direction::Incoming);
    assert_eq!(t.outgoing_len(), 0);
    assert_eq!(t.ne(), Some(256));
}

#[test]
fn extended_forms_and_bad_le_are_refused() {
    // Cases 2E, 3E, 4E are not built; Le 0 is no value of Ne (§12.2.3: Ne from 1 to 256).
    let big = [0u8; 256];
    assert_eq!(
        Tpdu::from_command(&Command::new(0, 0xB0, 0, 0).with_data(&big)),
        Err(T0Error::Extended)
    );
    assert_eq!(
        Tpdu::from_command(&Command::new(0, 0xB0, 0, 0).with_le(257)),
        Err(T0Error::Extended)
    );
    assert_eq!(
        Tpdu::from_command(&Command::new(0, 0xB0, 0, 0).with_data(&[1]).with_le(65_536)),
        Err(T0Error::Extended)
    );
    assert_eq!(
        Tpdu::from_command(&Command::new(0, 0xB0, 0, 0).with_le(0)),
        Err(T0Error::InvalidNe(0))
    );
    assert_eq!(
        Tpdu::outgoing(0, 0xB0, 0, 0, 257),
        Err(T0Error::InvalidNe(257))
    );
    assert_eq!(
        Tpdu::incoming(0, 0xDA, 0, 0, &big),
        Err(T0Error::DataTooLong(256))
    );
}

#[test]
fn cla_ff_and_ins_6x_9x_are_invalid_in_the_header() {
    // §10.3.2: "The value 'FF' is invalid" for CLA; "The values '6X' and '9X' are invalid" for INS.
    assert_eq!(
        Tpdu::from_command(&Command::new(0xFF, 0xA4, 0, 0)),
        Err(T0Error::InvalidCla)
    );
    for hi in [0x60u8, 0x90] {
        for lo in 0..16 {
            let ins = hi | lo;
            assert_eq!(
                Tpdu::from_command(&Command::new(0x00, ins, 0, 0)),
                Err(T0Error::InvalidIns(ins))
            );
            assert_eq!(
                Tpdu::outgoing(0x00, ins, 0, 0, 1),
                Err(T0Error::InvalidIns(ins))
            );
        }
    }
    // the neighbours are fine
    assert!(Tpdu::from_command(&Command::new(0x00, 0x5F, 0, 0)).is_ok());
    assert!(Tpdu::from_command(&Command::new(0x00, 0x70, 0, 0)).is_ok());
    assert!(Tpdu::from_command(&Command::new(0x00, 0x8F, 0, 0)).is_ok());
    assert!(Tpdu::from_command(&Command::new(0x00, 0xA0, 0, 0)).is_ok());
}

#[test]
fn a_61xx_is_followed_by_the_existing_get_response_builder_and_mapped_as_case_2() {
    // Reuse, not repetition: apdu_core builds the GET RESPONSE of 61xx; this crate maps it. §12.2.5 case 4S.3.
    let sw = StatusWord::new(0x61, 0x10);
    let gr = get_response_for(0x00, sw).unwrap();
    let t = Tpdu::from_command(&gr).unwrap();
    assert_eq!(t.header(), [0x00, 0xC0, 0x00, 0x00, 0x10]);
    assert_eq!(t.direction(), Direction::Outgoing);
    // 61 00 is 256 and goes out as P3 = 00
    let gr = get_response_for(0x00, StatusWord::new(0x61, 0x00)).unwrap();
    assert_eq!(
        Tpdu::from_command(&gr).unwrap().header(),
        [0, 0xC0, 0, 0, 0]
    );
}

// --- procedure bytes (§10.3.3, Table 11) ------------------------------------------------------

#[test]
fn table_11_classes_hold_for_every_byte_and_every_valid_ins() {
    for ins in 0u8..=255 {
        if matches!(ins >> 4, 0x6 | 0x9) {
            continue;
        }
        // INS xor FF is never '6X' or '9X' for a valid INS, so ACK cannot collide with SW1.
        assert!(!matches!((ins ^ 0xFF) >> 4, 0x6 | 0x9), "INS {ins:02X}");
        for b in 0u8..=255 {
            let got = classify(ins, b);
            let want = if b == 0x60 {
                Some(Procedure::Null)
            } else if matches!(b >> 4, 0x6 | 0x9) {
                Some(Procedure::Sw1(b))
            } else if b == ins {
                Some(Procedure::AckAll)
            } else if b == ins ^ 0xFF {
                Some(Procedure::AckOne)
            } else {
                None
            };
            assert_eq!(got, want, "INS {ins:02X} byte {b:02X}");
        }
    }
}

#[test]
fn the_header_goes_out_as_five_bytes_and_the_engine_then_waits() {
    let t = Tpdu::from_command(&Command::new(0x00, 0xA4, 0x04, 0x0C)).unwrap();
    let mut l = Link::new();
    assert_eq!(l.sent(&t, Event::Start), [0x00, 0xA4, 0x04, 0x0C, 0x00]);
}

#[test]
fn incoming_ack_ins_sends_all_remaining_data_then_waits_for_a_procedure_byte() {
    // Case 3S, constructed. ACK = INS: "All remaining data bytes ... shall be transferred".
    let data = [0x3F, 0x00, 0x11];
    let t = Tpdu::from_command(&Command::new(0x00, 0xA4, 0x00, 0x00).with_data(&data)).unwrap();
    let mut l = Link::new();
    assert_eq!(l.sent(&t, Event::Start), [0x00, 0xA4, 0x00, 0x00, 0x03]);
    assert_eq!(l.sent(&t, Link::ch(0xA4)), data);
    l.recv(&t, Link::ch(0x90));
    let (d, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(d, Vec::<u8>::new());
    assert_eq!(sw, StatusWord::SUCCESS);
}

#[test]
fn incoming_ack_ins_xor_ff_sends_one_byte_at_a_time() {
    // Table 11: INS xor FF -> "The next data byte (if it exists)", then a procedure byte.
    let data = [0x11, 0x22, 0x33];
    let t = Tpdu::from_command(&Command::new(0x00, 0xD6, 0, 0).with_data(&data)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    assert_eq!(l.sent(&t, Link::ch(!0xD6)), [0x11]);
    assert_eq!(l.sent(&t, Link::ch(!0xD6)), [0x22]);
    // then ACK = INS: the rest, which is the last byte
    assert_eq!(l.sent(&t, Link::ch(0xD6)), [0x33]);
    l.recv(&t, Link::ch(0x90));
    let (_, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(sw, StatusWord::SUCCESS);
}

#[test]
fn an_ack_with_no_data_left_sends_nothing_and_waits_again() {
    // "if any bytes remain" / "if it exists": case 1 has none, and so has a command whose data is all sent.
    let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0, 0)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0x44));
    l.recv(&t, Link::ch(!0x44));
    l.recv(&t, Link::ch(0x6A));
    let (_, sw) = l.done(&t, Link::ch(0x86));
    assert_eq!(sw, StatusWord::new(0x6A, 0x86));

    let t = Tpdu::from_command(&Command::new(0x00, 0xD6, 0, 0).with_data(&[7])).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    assert_eq!(l.sent(&t, Link::ch(0xD6)), [7]);
    l.recv(&t, Link::ch(0xD6)); // a second ACK: nothing remains
}

#[test]
fn null_bytes_request_no_action_and_may_repeat() {
    let t = Tpdu::from_command(&Command::new(0x00, 0xD6, 0, 0).with_data(&[7, 8])).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0x60));
    l.recv(&t, Link::ch(0x60));
    assert_eq!(l.sent(&t, Link::ch(0xD6)), [7, 8]);
    l.recv(&t, Link::ch(0x60));
    l.recv(&t, Link::ch(0x90));
    let (_, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(sw, StatusWord::SUCCESS);
}

#[test]
fn sw2_has_no_restriction_and_60_as_sw2_is_not_a_null_byte() {
    // §10.3.3: "There is no restriction on SW2 value."
    let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0, 0)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0x6E));
    let (_, sw) = l.done(&t, Link::ch(0x60));
    assert_eq!(sw, StatusWord::new(0x6E, 0x60));
}

#[test]
fn sw1_of_9x_and_6x_ends_the_command_with_no_data_action() {
    for sw1 in [0x61u8, 0x62, 0x63, 0x67, 0x6C, 0x6F, 0x90, 0x91, 0x9F] {
        let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0, 0)).unwrap();
        let mut l = Link::new();
        l.sent(&t, Event::Start);
        l.recv(&t, Link::ch(sw1));
        let (d, sw) = l.done(&t, Link::ch(0x10));
        assert_eq!(d, Vec::<u8>::new());
        assert_eq!(sw, StatusWord::new(sw1, 0x10));
    }
}

#[test]
fn an_unlisted_procedure_byte_is_invalid_and_ends_the_command() {
    // §10.3.3 "Any other value is invalid". INS xor 01 and INS xor FE, the deprecated ACKs of earlier
    // editions, are in this class here.
    for bad in [0x00u8, 0x44 ^ 0x01, 0x44 ^ 0xFE, 0x5F, 0xFF] {
        let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0, 0)).unwrap();
        let mut l = Link::new();
        l.sent(&t, Event::Start);
        assert_eq!(
            l.ev(&t, Link::ch(bad)),
            Err(T0Error::InvalidProcedureByte(bad))
        );
        // the engine is idle again: a new command starts
        l.sent(&t, Event::Start);
    }
}

// --- outgoing transfers (case 2) ---------------------------------------------------------------

#[test]
fn outgoing_ack_ins_receives_p3_bytes_then_a_procedure_byte() {
    // Case 2S, constructed: Le 3, ACK = INS, three data bytes, then 90 00.
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(3)).unwrap();
    let mut l = Link::new();
    assert_eq!(l.sent(&t, Event::Start), [0x00, 0xB0, 0, 0, 3]);
    l.recv(&t, Link::ch(0xB0));
    l.recv(&t, Link::ch(0xDE));
    l.recv(&t, Link::ch(0xAD));
    l.recv(&t, Link::ch(0xBE));
    l.recv(&t, Link::ch(0x90));
    let (d, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(d, [0xDE, 0xAD, 0xBE]);
    assert_eq!(sw, StatusWord::SUCCESS);
}

#[test]
fn data_bytes_that_look_like_procedure_bytes_are_data() {
    // The engine counts: 60, INS, INS xor FF and 6C inside the data run are data.
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(4)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0xB0));
    for b in [0x60, 0xB0, 0x4F, 0x6C] {
        l.recv(&t, Link::ch(b));
    }
    l.recv(&t, Link::ch(0x90));
    let (d, _) = l.done(&t, Link::ch(0x00));
    assert_eq!(d, [0x60, 0xB0, 0x4F, 0x6C]);
}

#[test]
fn outgoing_p3_zero_is_256_bytes() {
    // §10.3.2 and §12.2.3: P3 = 00 in an outgoing transfer is a 256-byte transfer.
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(256)).unwrap();
    let mut l = Link::new();
    assert_eq!(l.sent(&t, Event::Start)[4], 0x00);
    l.recv(&t, Link::ch(0xB0));
    for i in 0..256u32 {
        l.recv(&t, Link::ch(u8::try_from(i % 200).unwrap()));
    }
    l.recv(&t, Link::ch(0x90));
    let (d, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(d.len(), 256);
    assert_eq!(d[255], 55);
    assert_eq!(sw, StatusWord::SUCCESS);
}

#[test]
fn outgoing_ack_ins_xor_ff_receives_one_byte_then_a_procedure_byte() {
    // Table 11: INS xor FF -> the next data byte, then a procedure byte (here a NULL, then ACK = INS for the rest).
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(3)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(!0xB0));
    l.recv(&t, Link::ch(0x01));
    // one byte only: the next character is a procedure byte, so a NULL is accepted as one
    l.recv(&t, Link::ch(0x60));
    l.recv(&t, Link::ch(0xB0));
    l.recv(&t, Link::ch(0x02));
    l.recv(&t, Link::ch(0x03));
    l.recv(&t, Link::ch(0x90));
    let (d, _) = l.done(&t, Link::ch(0x00));
    assert_eq!(d, [1, 2, 3]);
}

#[test]
fn a_status_before_the_data_ends_the_command_with_what_was_received() {
    // 6C xx on a case 2 TPDU: the engine reports it; the resend with P3 = SW2 is the exchange layer's.
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(256)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0x6C));
    let (d, sw) = l.done(&t, Link::ch(0x12));
    assert_eq!(d, Vec::<u8>::new());
    assert_eq!(sw, StatusWord::new(0x6C, 0x12));
    // and the existing reissue builder gives the command the engine then maps
    let resent =
        apdu_core::reissue_with_exact_le(Command::new(0, 0xB0, 0, 0).with_le(256), sw).unwrap();
    assert_eq!(
        Tpdu::from_command(&resent).unwrap().header(),
        [0, 0xB0, 0, 0, 0x12]
    );
}

#[test]
fn a_61xx_is_returned_not_acted_on() {
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(2)).unwrap();
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0xB0));
    l.recv(&t, Link::ch(0x01));
    l.recv(&t, Link::ch(0x02));
    l.recv(&t, Link::ch(0x61));
    let (d, sw) = l.done(&t, Link::ch(0x20));
    assert_eq!(d, [1, 2]);
    assert_eq!(sw, StatusWord::new(0x61, 0x20));
}

// --- time-out, state and buffers ----------------------------------------------------------------

#[test]
fn a_time_out_at_any_point_is_the_card_showing_disapproval() {
    // §10.3.3: "show its disapproval by becoming unresponsive (WT will be exceeded)".
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(3)).unwrap();
    // after the header
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    assert_eq!(l.ev(&t, Event::Timeout), Err(T0Error::Unresponsive));
    // in the middle of the data
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0xB0));
    l.recv(&t, Link::ch(1));
    assert_eq!(l.ev(&t, Event::Timeout), Err(T0Error::Unresponsive));
    // after SW1
    let mut l = Link::new();
    l.sent(&t, Event::Start);
    l.recv(&t, Link::ch(0x90));
    assert_eq!(l.ev(&t, Event::Timeout), Err(T0Error::Unresponsive));
    // and the engine can start again
    l.sent(&t, Event::Start);
}

#[test]
fn events_out_of_state_are_refused_and_a_refusal_does_not_end_the_command() {
    let t = Tpdu::from_command(&Command::new(0x00, 0x44, 0, 0)).unwrap();
    let mut l = Link::new();
    assert_eq!(l.ev(&t, Link::ch(0x90)), Err(T0Error::NoTransaction));
    assert_eq!(l.ev(&t, Event::Timeout), Err(T0Error::NoTransaction));
    l.sent(&t, Event::Start);
    assert_eq!(l.ev(&t, Event::Start), Err(T0Error::Busy));
    // the command is still running: SW1 SW2 completes it
    l.recv(&t, Link::ch(0x90));
    let (_, sw) = l.done(&t, Link::ch(0x00));
    assert_eq!(sw, StatusWord::SUCCESS);
    // done: idle again
    assert_eq!(l.ev(&t, Link::ch(0x90)), Err(T0Error::NoTransaction));
}

#[test]
fn buffers_are_checked_before_anything_is_sent() {
    let t = Tpdu::from_command(&Command::new(0x00, 0xB0, 0, 0).with_le(256)).unwrap();
    let mut eng = T0Engine::new();
    let mut tx = [0u8; 260];
    let mut small = [0u8; 255];
    assert_eq!(
        eng.step(&t, Event::Start, &mut tx, &mut small),
        Err(T0Error::ResponseBufferTooSmall {
            needed: 256,
            available: 255
        })
    );
    let mut tiny = [0u8; 4];
    let mut out = [0u8; 256];
    assert_eq!(
        eng.step(&t, Event::Start, &mut tiny, &mut out),
        Err(T0Error::TxBufferTooSmall {
            needed: 5,
            available: 4
        })
    );
    // and a TPDU whose data does not fit tx when the ACK arrives
    let t =
        Tpdu::from_command(&Command::new(0x00, 0xD6, 0, 0).with_data(&[1, 2, 3, 4, 5, 6])).unwrap();
    let mut tx5 = [0u8; 5];
    eng.step(&t, Event::Start, &mut tx5, &mut out).unwrap();
    assert_eq!(
        eng.step(&t, Event::Character(0xD6), &mut tx5, &mut out),
        Err(T0Error::TxBufferTooSmall {
            needed: 6,
            available: 5
        })
    );
}
