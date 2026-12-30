//! Valid messages and PIN structures, then damaged; random runs of the slot rules. `fuzz.rs` feeds the
//! decoders messages shaped from random bytes. No new dependency.
//!
//! Not vectors: every message is constructed. Checked: no panic; what parses encodes and parses to the same
//! value; a slot is freed only by the response of the command it holds.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use ccid_usb::proto::{
    Command, CommandBody, Limits, PinOperation, PowerSelect, Response, ResponseBody, SlotChanges,
    SlotError, SlotState, SlotStatus, bulk_frame_len,
};

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 16) % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn damage(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..self.below(3) {
            if bytes.is_empty() {
                return;
            }
            let at = self.below(bytes.len());
            match self.below(5) {
                0 => bytes[at] ^= 1 << self.below(8),
                1 => bytes.truncate(at),
                2 => bytes.push(self.byte()),
                3 => bytes[at] = [0, 1, 4, 5, 7, 8, 0x80, 0xFF][self.below(8)],
                _ => bytes[at] = self.byte(),
            }
        }
    }
}

/// constructed: a `bPINOperation` structure of each kind.
fn pin_structure(r: &mut Rng) -> Vec<u8> {
    let op = r.below(7) as u8;
    let n = match op {
        0 => 14 + r.below(20),
        1 => 13 + r.below(20),
        5 => r.below(5),
        6 => 3,
        _ => 0,
    };
    let mut out = vec![op];
    out.extend(r.bytes(n));
    if op == 1 {
        out[11] = r.below(5) as u8; // bNumberMessage, which lays out the tail
    }
    out
}

#[test]
fn damaged_pin_structures_round_trip_when_they_parse() {
    let mut r = Rng(0x0CC1_D001);
    let (mut parsed, mut tails) = (0, 0);
    for _ in 0..100_000 {
        let mut bytes = pin_structure(&mut r);
        r.damage(&mut bytes);
        let Ok(operation) = PinOperation::parse(&bytes) else {
            continue;
        };
        parsed += 1;
        assert_eq!(operation.encoded_len(), bytes.len());
        let mut out = vec![0u8; bytes.len()];
        assert_eq!(operation.encode_into(&mut out), Ok(bytes.len()));
        assert_eq!(out, bytes);
        assert!(operation.encode_into(&mut out[..bytes.len() - 1]).is_err());
        let _ = operation.check_ins();
        if let PinOperation::Modify(m) = operation {
            if let Some(tail) = m.tail_layout() {
                tails += 1;
                assert_eq!(tail.msg_indices.len() + 3 + tail.apdu.len(), m.tail.len());
            }
        }
    }
    assert!(parsed > 50_000 && tails > 5000, "{parsed} {tails}");
}

fn command(r: &mut Rng, data: &[u8], slot: u8, seq: u8) -> Vec<u8> {
    let body = match r.below(6) {
        0 => CommandBody::IccPowerOn {
            power_select: [PowerSelect::Automatic, PowerSelect::V5_0, PowerSelect::V3_0]
                [r.below(3)],
        },
        1 => CommandBody::IccPowerOff,
        2 => CommandBody::Abort,
        3 => CommandBody::Escape { data },
        _ => CommandBody::XfrBlock {
            bwi: r.byte(),
            level_parameter: [0, 1, 2, 3, 0x10][r.below(5)],
            data,
        },
    };
    let c = Command { slot, seq, body };
    let mut out = vec![0; c.encoded_len()];
    c.encode_into(&mut out).unwrap();
    out
}

#[test]
fn damaged_messages_round_trip_when_they_parse() {
    let mut r = Rng(0x0CC1_D002);
    let limits = Limits::default();
    let (mut commands, mut responses) = (0, 0);
    for _ in 0..60_000 {
        let n = [0, 1, 10, 261, 600][r.below(5)];
        let data = r.bytes(n);
        let (slot, seq) = (r.byte(), r.byte());
        let mut bytes = command(&mut r, &data, slot, seq);
        r.damage(&mut bytes);
        if let Ok(c) = Command::parse(&bytes, &limits) {
            commands += 1;
            assert_eq!(bulk_frame_len(&bytes), Ok(bytes.len()));
            let mut out = vec![0; c.encoded_len()];
            assert_eq!(c.encode_into(&mut out), Ok(bytes.len()));
            assert_eq!(Command::parse(&out, &limits), Ok(c));
        }

        let response = Response {
            slot,
            seq,
            status: SlotStatus(r.byte()),
            error: SlotError(r.byte()),
            body: ResponseBody::DataBlock {
                chain_parameter: r.byte(),
                data: &data,
            },
        };
        let mut bytes = vec![0; response.encoded_len()];
        response.encode_into(&mut bytes).unwrap();
        r.damage(&mut bytes);
        if let Ok(p) = Response::parse(&bytes, &limits) {
            responses += 1;
            let mut out = vec![0; p.encoded_len()];
            assert_eq!(p.encode_into(&mut out), Ok(bytes.len()));
            assert_eq!(Response::parse(&out, &limits), Ok(p));
        }
    }
    assert!(
        commands > 30_000 && responses > 30_000,
        "{commands} {responses}"
    );
}

#[test]
fn a_slot_is_freed_only_by_the_response_of_the_command_it_holds() {
    let mut r = Rng(0x0CC1_D003);
    let limits = Limits::default();
    let (mut accepted, mut freed) = (0, 0);
    for _ in 0..2000 {
        let mut slot = SlotState::new(r.below(2) == 0);
        // the command held: its bSeq and response type
        let mut held: Option<(u8, u8)> = None;
        for _ in 0..200 {
            let seq = r.byte() % 4;
            if r.below(2) == 0 {
                let bytes = command(&mut r, &[], 0, seq);
                let c = Command::parse(&bytes, &limits).unwrap();
                let busy = slot.is_busy();
                if slot.accept(&c).is_ok() {
                    accepted += 1;
                    assert!(!busy || c.body == CommandBody::Abort);
                    held = Some((seq, c.body.response_type()));
                }
            } else {
                let response = Response {
                    slot: 0,
                    seq,
                    status: SlotStatus(r.byte() & 0xC3),
                    error: SlotError(r.byte()),
                    body: if r.below(2) == 0 {
                        ResponseBody::DataBlock {
                            chain_parameter: 0,
                            data: &[],
                        }
                    } else {
                        ResponseBody::Escape { data: &[] }
                    },
                };
                // bmCommandStatus 0 and 1 end a command; 2 (time extension) and 3 (reserved) do not
                let ends =
                    response.status.0 >> 6 < 2 && held == Some((seq, response.body.message_type()));
                assert_eq!(slot.respond(&response), ends);
                if ends {
                    held = None;
                    freed += 1;
                }
            }
            assert_eq!(slot.is_busy(), held.is_some());
            match r.below(100) {
                0 => slot.card_removed(),
                1 => slot.deactivated(),
                2 => {
                    slot.resume();
                    held = None;
                }
                _ => {}
            }
        }
    }
    assert!(accepted > 30_000 && freed > 800, "{accepted} {freed}");
}

#[test]
fn any_slot_number_is_answered_by_the_slot_change_map() {
    for slot in [
        0,
        1,
        7,
        128,
        255,
        256,
        usize::MAX / 2,
        usize::MAX / 2 + 1,
        usize::MAX,
    ] {
        let changes = SlotChanges::from_bytes(&[0xFF; 4]);
        assert_eq!(changes.present(slot), slot < 16, "{slot}");
        assert_eq!(changes.changed(slot), slot < 16, "{slot}");
        let mut buf = [0u8; 4];
        assert_eq!(
            SlotChanges::set(&mut buf, slot, true, true).is_ok(),
            slot < 16,
            "{slot}"
        );
        let _ = SlotChanges::byte_len_for_slots(slot);
    }
}
