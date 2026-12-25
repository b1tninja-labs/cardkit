//! Deterministic pseudo-random bytes through every public parser: none may panic.

#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::large_stack_arrays
)]

use apdu_core::t1::{Block, Edc, Params};
use apdu_core::{
    Atr, Class, Command, EfAtr, EnvelopeKind, EnvelopeSplitter, FileControlParameters,
    FileDescriptor, Fragmenter, Historical, InitialAccess, Pps, Response, StatusWord, tlv_objects,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn fill(&mut self, buf: &mut [u8], bias: bool) {
        for b in buf.iter_mut() {
            let r = self.next();
            *b = if bias {
                // Favour the values that steer the parsers: 00, 0F, 1F, 80, 81, FF and low nibbles.
                match r % 8 {
                    0 => 0x00,
                    1 => 0xFF,
                    2 => 0x80 | (r >> 8) as u8 & 0x0F,
                    3 => (r >> 8) as u8 & 0x0F,
                    4 => 0x1F,
                    _ => (r >> 16) as u8,
                }
            } else {
                (r >> 24) as u8
            };
        }
    }
}

fn exercise(bytes: &[u8]) {
    if let Ok(atr) = Atr::parse(bytes) {
        let _ = atr.fi_di();
        let _ = atr.starting_parameters();
        let _ = atr.waiting_integer();
        let _ = atr.specific_mode();
        let _ = atr.spu_use();
        let _ = atr.clock_stop();
        let _ = atr.classes();
        let _ = atr.first_protocol();
        for i in 0..40 {
            let _ = atr.group_type(i);
        }
        for t in 0..=16 {
            for n in 0..3 {
                let _ = atr.protocol_bytes(t, n);
            }
        }
        let _ = atr.type_15_bytes();
        if let Ok(fd) = atr.fi_di() {
            let _ = atr.guard_time(fd);
            let _ = atr.t1_character_guard_time(fd);
            let _ = fd.bwt(4);
            let _ = fd.cwt(13);
            let _ = fd.t0_waiting_time(atr.waiting_integer());
            let _ = fd.guard_time(fd, atr.extra_guard_time());
            let _ = fd.to_byte();
            let _ = fd.bit_rate(5_000_000);
        }
        let _ = Params::from_atr(&atr);
        if let Ok(h) = Historical::parse(atr.historical_bytes()) {
            historical(&h);
        }
    }
    if let Ok(p) = Pps::parse(bytes) {
        let _ = p.encode();
        let _ = p.fi_di();
        let _ = p.accepts(&p);
    }
    for edc in [Edc::Lrc, Edc::Crc] {
        if let Ok(b) = Block::parse(bytes, edc) {
            let mut out = [0u8; 300];
            let n = b.encode_into(edc, &mut out).unwrap();
            assert_eq!(&out[..n], bytes);
        }
    }
    if let Ok(h) = Historical::parse(bytes) {
        historical(&h);
    }
    let _ = tlv_objects(bytes).with_ff_tags().count();
    for t in tlv_objects(bytes).flatten() {
        let _ = t.is_constructed();
        let _ = t.to_compact();
    }
    let fcp = FileControlParameters::new(bytes);
    let _ = fcp.file_descriptor();
    let _ = fcp.life_cycle();
    let _ = fcp.object(0x82);
    let _ = FileControlParameters::from_template(bytes);
    if let Ok(fd) = FileDescriptor::parse(bytes) {
        let _ = fd.descriptor.file_type();
    }
    if let Ok(ia) = InitialAccess::from_value(bytes) {
        let _ = ia.command();
    }
    for e in apdu_core::EfDir::new(bytes).entries().flatten() {
        if let apdu_core::DirEntry::Template(t) = e {
            let _ = (
                t.aid(),
                t.label(),
                t.file_reference(),
                t.url(),
                t.selection(),
            );
            let _ = t.command_apdus().count();
        }
    }
    let _ = apdu_core::ApplicationTemplate::from_value(bytes);
    if let Ok(p) = apdu_core::select_path(bytes, apdu_core::PathTarget::Ef) {
        let _ = p.count();
    }
    let ef = EfAtr::new(bytes);
    let _ = ef.card_service_data();
    let _ = ef.card_life_cycle();
    if let Some(Ok(ia)) = ef.initial_access() {
        let _ = ia.command();
    }
    for o in ef.objects().flatten() {
        let _ = o.to_compact();
    }
    if let Some(&cla) = bytes.first() {
        let c = Class::decode(cla);
        let _ = c.encode();
        let _ = apdu_core::try_set_chaining(cla);
        let _ = apdu_core::try_clear_chaining(cla);
    }
    if let Ok(r) = Response::parse(bytes) {
        let sw = r.status;
        let _ = (
            sw.class(),
            sw.validity(),
            sw.specific(),
            sw.response_data_allowed(),
        );
        let _ = apdu_core::get_response_for(0, sw);
    }
    if let Ok((cmd, form)) = Command::parse(bytes) {
        let mut out = [0u8; 70_000];
        let n = cmd.encode_into(form, &mut out).unwrap();
        assert_eq!(&out[..n], bytes, "re-encode of a parsed command");
        let _ = apdu_core::reissue_with_exact_le(cmd, StatusWord(0x6C00));
        for part in Fragmenter::new(cmd) {
            let _ = part.natural_form();
        }
    }
    for seg in [1usize, 7, 255] {
        let s =
            EnvelopeSplitter::with_segment_len(0, EnvelopeKind::CommandApdu, bytes, seg).unwrap();
        let n = s.len();
        assert_eq!(s.count(), n);
    }
}

fn historical(h: &Historical<'_>) {
    let _ = h.category();
    for o in h.objects().flatten() {
        let _ = (o.kind(), o.country_indicator());
    }
    let _ = h.dir_data_reference();
    let _ = h.status_indicator();
    let _ = h.card_capabilities();
    let _ = h.capability_tables();
    let _ = h.card_service_data();
}

#[test]
fn random_bytes_do_not_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut buf = [0u8; 300];
    for round in 0..400_000u32 {
        let len = (rng.next() % 40) as usize;
        let len = if round % 50 == 0 {
            (rng.next() % 300) as usize
        } else {
            len
        };
        rng.fill(&mut buf[..len], round % 2 == 0);
        if round % 3 == 0 && len > 0 {
            buf[0] = if round % 2 == 0 { 0x3B } else { 0xFF };
        }
        exercise(&buf[..len]);
    }
}

#[test]
fn well_checked_frames_do_not_panic() {
    let mut rng = Rng(777);
    let mut buf = [0u8; 300];
    for round in 0..300_000u32 {
        // PPS: PPSS, PPS0, up to three options, PCK.
        let n = 2 + (rng.next() % 5) as usize;
        rng.fill(&mut buf[..n], true);
        buf[0] = 0xFF;
        buf[n] = buf[..n].iter().fold(0, |a, b| a ^ b);
        if let Ok(p) = Pps::parse(&buf[..=n]) {
            let q = Pps::parse(&p.encode()[..p.len()]).unwrap();
            assert_eq!(p, q);
            let _ = p.accepts(&q);
        }
        // T=1 block with a right LRC or CRC.
        let inf = (rng.next() % 12) as usize;
        rng.fill(&mut buf[..3 + inf], round % 2 == 0);
        buf[2] = if round % 5 == 0 { 0xFF } else { inf as u8 };
        let edc = if round % 2 == 0 { Edc::Lrc } else { Edc::Crc };
        let body = 3 + inf;
        match edc {
            Edc::Lrc => buf[body] = buf[..body].iter().fold(0, |a, b| a ^ b),
            Edc::Crc => {
                let [lo, hi] = apdu_core::t1::crc16(&buf[..body]).to_le_bytes();
                buf[body] = lo;
                buf[body + 1] = hi;
            }
        }
        let total = body + edc.len();
        if let Ok(b) = Block::parse(&buf[..total], edc) {
            let mut out = [0u8; 300];
            let w = b.encode_into(edc, &mut out).unwrap();
            assert_eq!(&out[..w], &buf[..total]);
        }
    }
}
