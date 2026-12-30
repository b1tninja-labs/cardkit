//! Deterministic pseudo-random bytes into every decoder. No new dependency.
//!
//! Checked: no panic; a message that parses re-encodes to a message that parses to the same
//! value (strict RFU is off, so the bytes themselves may differ in RFU positions); the encoded
//! length matches `encoded_len`; `bulk_frame_len` agrees with what `parse` accepts.

use ccid_usb::proto::{
    Command, Header, Interrupt, Limits, PinOperation, Response, SlotChanges, bulk_frame_len,
    pin_operation,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap()
    }
    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

const COMMANDS: [u8; 14] = [
    0x62, 0x63, 0x65, 0x6F, 0x6C, 0x6D, 0x61, 0x6B, 0x6E, 0x6A, 0x69, 0x71, 0x72, 0x73,
];
const RESPONSES: [u8; 5] = [0x80, 0x81, 0x82, 0x83, 0x84];

fn message(rng: &mut Rng, types: &[u8]) -> Vec<u8> {
    let mut n = match rng.below(4) {
        0 => 0,
        1 => 5,
        2 => 7,
        _ => rng.below(40),
    };
    if (types.contains(&0x73) || types.contains(&0x84)) && rng.below(2) == 0 {
        n = 8;
    }
    let mut v = vec![0u8; 10 + n];
    for b in &mut v {
        *b = rng.byte();
    }
    if rng.below(8) != 0 {
        v[0] = types[rng.below(types.len())];
    }
    let dw = match rng.below(10) {
        0 => u32::try_from(rng.next() >> 32).unwrap(),
        1 => u32::try_from(n + rng.below(3)).unwrap().saturating_sub(1),
        _ => u32::try_from(n).unwrap(),
    };
    v[1..5].copy_from_slice(&dw.to_le_bytes());
    if rng.below(2) == 0 {
        v[7] = rng.byte() % 4;
        v[8] = 0;
        v[9] = rng.byte() % 2;
    }
    v
}

#[test]
fn decoders_never_panic_and_what_parses_round_trips() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let limits = Limits::default();
    let (mut cmds, mut resps, mut pins, mut ints) = (0, 0, 0, 0);
    for _ in 0..300_000 {
        let m = message(&mut rng, &COMMANDS);
        if let Ok(c) = Command::parse(&m, &limits) {
            cmds += 1;
            let mut out = vec![0u8; c.encoded_len()];
            assert_eq!(c.encode_into(&mut out), Ok(m.len()), "{m:02X?}");
            assert_eq!(Command::parse(&out, &limits), Ok(c), "{m:02X?}");
            assert_eq!(bulk_frame_len(&m), Ok(m.len()));
            if !out.is_empty() {
                let mut small = vec![0u8; out.len() - 1];
                assert!(c.encode_into(&mut small).is_err());
            }
        }
        let m = message(&mut rng, &RESPONSES);
        if let Ok(r) = Response::parse(&m, &limits) {
            resps += 1;
            let mut out = vec![0u8; r.encoded_len()];
            assert_eq!(r.encode_into(&mut out), Ok(m.len()), "{m:02X?}");
            assert_eq!(Response::parse(&out, &limits), Ok(r), "{m:02X?}");
        }
        let _ = Header::parse(&m);
        let _ = bulk_frame_len(&m);
        // Interrupt-IN: random type among the two and others
        let k = rng.below(12);
        let mut i: Vec<u8> = (0..k).map(|_| rng.byte()).collect();
        if !i.is_empty() && rng.below(3) != 0 {
            i[0] = 0x50 + u8::try_from(rng.below(2)).unwrap();
        }
        if let Ok(p) = Interrupt::parse(&i) {
            ints += 1;
            let mut out = vec![0u8; p.encoded_len()];
            assert_eq!(p.encode_into(&mut out), Ok(i.len()));
            assert_eq!(Interrupt::parse(&out), Ok(p));
            if let Interrupt::NotifySlotChange(s) = p {
                for slot in 0..40 {
                    let _ = (s.present(slot), s.changed(slot));
                }
            }
        }
        // PIN operation
        let k = rng.below(40);
        let mut d: Vec<u8> = (0..k).map(|_| rng.byte()).collect();
        if !d.is_empty() && rng.below(2) == 0 {
            d[0] = u8::try_from(rng.below(8)).unwrap();
        }
        if let Ok(p) = PinOperation::parse(&d) {
            pins += 1;
            let mut out = vec![0u8; p.encoded_len()];
            assert_eq!(p.encode_into(&mut out), Ok(d.len()), "{d:02X?}");
            assert_eq!(out, d, "{d:02X?}");
            if let PinOperation::Modify(m) = p {
                let _ = m.tail_layout();
            }
        }
        let _ = pin_operation(u16::try_from(rng.below(4)).unwrap(), &d);
        let mut buf = vec![0u8; rng.below(6)];
        let _ = SlotChanges::set(&mut buf, rng.below(40), true, false);
    }
    eprintln!("parsed: {cmds} commands, {resps} responses, {ints} interrupts, {pins} pin ops");
    assert!(cmds > 1000 && resps > 1000 && ints > 1000 && pins > 1000);
}
