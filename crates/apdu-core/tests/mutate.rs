//! Valid structures, then damaged: bit flips, cuts, insertions and lengths that lie. `panic_free.rs` feeds
//! random bytes; starting from what parses reaches the code behind the first length check. No new dependency.
//!
//! Not vectors: every structure here is constructed. Checked: no panic; what a parser hands out lies inside
//! what it was given; an iterator yields no more items than there are bytes; what parses and can be encoded
//! comes back as it was; what is split comes back whole.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use apdu_core::t1::{Block, Edc};
use apdu_core::{
    ApplicationTemplate, Atr, Command, DirEntry, EfAtr, EfDir, EnvelopeKind, EnvelopeSplitter,
    FileControlParameters, Fragmenter, Historical, PathTarget, Pps, select_path, tlv_objects,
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
        for _ in 0..self.below(4) {
            if bytes.is_empty() {
                return;
            }
            let at = self.below(bytes.len());
            match self.below(7) {
                0 => bytes[at] ^= 1 << self.below(8),
                1 => bytes.truncate(at),
                2 => bytes.insert(at, self.byte()),
                3 => {
                    bytes.remove(at);
                }
                4 => bytes[at] = [0x00, 0x1F, 0x7F, 0x80, 0x81, 0x82, 0x84, 0xFF][self.below(8)],
                5 => bytes[at] = bytes[at].wrapping_add(1),
                _ => bytes[at] = self.byte(),
            }
        }
    }
}

fn inside(part: &[u8], whole: &[u8]) -> bool {
    let (p, w) = (part.as_ptr_range(), whole.as_ptr_range());
    part.is_empty() || (w.start <= p.start && p.end <= w.end)
}

fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    match value.len() {
        n @ 0..=0x7F => out.push(n as u8),
        n @ 0x80..=0xFF => out.extend([0x81, n as u8]),
        n => {
            out.push(0x82);
            out.extend((n as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

/// Data objects of the tags the card structures use, nested now and then.
fn objects(r: &mut Rng, depth: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..r.below(6) {
        let tag: &[u8] = [
            &[0x61][..],
            &[0x4F],
            &[0x50],
            &[0x51],
            &[0x52],
            &[0x5F, 0x50],
            &[0x62],
            &[0x82],
            &[0x8A],
            &[0x47],
            &[0x46],
            &[0x43],
            &[0x44],
            &[0x48],
            &[0x7F, 0x66],
        ][r.below(15)];
        let value = if depth < 2 && (tag == [0x61] || tag == [0x62]) {
            let mut inner = objects(r, depth + 1);
            // most application templates have the one identifier they need
            if tag == [0x61] && r.below(4) != 0 {
                let n = 1 + r.below(16);
                let mut with = tlv(&[0x4F], &r.bytes(n));
                with.append(&mut inner);
                inner = with;
            }
            inner
        } else {
            let n = [0, 1, 1, 2, 3, 5, 6, 16, 130, 300][r.below(10)];
            r.bytes(n)
        };
        out.extend(tlv(tag, &value));
    }
    out
}

fn walk(bytes: &[u8]) -> usize {
    let mut seen = 0;
    for t in tlv_objects(bytes) {
        seen += 1;
        assert!(seen <= bytes.len(), "more data objects than bytes");
        let Ok(t) = t else { break };
        assert!(inside(t.value, bytes));
        let _ = (t.is_constructed(), t.to_compact());
    }
    seen
}

#[test]
fn damaged_card_structures_stay_inside_their_bytes() {
    let mut r = Rng(0x7816_0004_0001);
    let (mut templates, mut descriptors, mut deep) = (0, 0, 0);
    for _ in 0..60_000 {
        let mut bytes = objects(&mut r, 0);
        r.damage(&mut bytes);
        deep += usize::from(walk(&bytes) > 2);
        let dir = EfDir::new(&bytes);
        assert!(dir.entries().count() <= bytes.len());
        for entry in dir.entries().flatten() {
            if let DirEntry::Template(t) = entry {
                templates += 1;
                template(&t, &bytes);
            }
        }
        let fcp = FileControlParameters::new(&bytes);
        descriptors += usize::from(matches!(fcp.file_descriptor(), Ok(Some(_))));
        let _ = fcp.life_cycle();
        if let Ok(Some(fcp)) = FileControlParameters::from_template(&bytes) {
            let _ = (fcp.file_descriptor(), fcp.life_cycle());
        }
        let atr = EfAtr::new(&bytes);
        let _ = (
            atr.card_capabilities(),
            atr.capability_tables(),
            atr.card_service_data(),
            atr.card_life_cycle(),
        );
        if let Some(Ok(access)) = atr.initial_access() {
            let _ = access.command();
        }
        if let Ok(path) = select_path(&bytes, PathTarget::Ef) {
            assert_eq!(path.count(), bytes.len() / 2);
        }
    }
    assert!(
        templates > 3000 && descriptors > 1000 && deep > 10_000,
        "{templates} {descriptors} {deep}"
    );
}

fn template(t: &ApplicationTemplate<'_>, whole: &[u8]) {
    assert!((1..=16).contains(&t.aid().len()) && inside(t.aid(), whole));
    for part in [t.label(), t.file_reference(), t.url()]
        .into_iter()
        .flatten()
    {
        assert!(inside(part, whole));
    }
    assert!(t.command_apdus().all(|c| inside(c, whole)));
    let _ = t.selection();
}

/// constructed: an ATR with up to five interface groups, historical bytes of a random category and the TCK
/// that the protocols call for.
fn atr(r: &mut Rng) -> Vec<u8> {
    let historical = match r.below(4) {
        0 => vec![0x80, 0x73, r.byte(), r.byte(), r.byte()],
        1 => vec![0x00, 0x31, r.byte(), 0x90, 0x00],
        2 => vec![0x10, r.byte()],
        _ => {
            let n = r.below(15);
            r.bytes(n)
        }
    };
    let mut out = vec![if r.below(8) == 0 { 0x3F } else { 0x3B }, 0];
    let groups = r.below(6);
    let mut protocol = 0;
    let mut format = 1;
    let mut total_t0_only = true;
    for i in 0..groups {
        let mut y = r.below(8) as u8;
        let more = i + 1 < groups;
        y |= u8::from(more) << 3;
        out[format] |= y << 4;
        for bit in 0..3 {
            if y & (1 << bit) != 0 {
                out.push(if bit == 0 && i == 0 {
                    [0x11, 0x13, 0x96, r.byte()][r.below(4)]
                } else {
                    r.byte()
                });
            }
        }
        if more {
            protocol = (protocol + r.below(2) as u8 * r.below(3) as u8).min(15);
            if i > 0 && r.below(6) == 0 {
                protocol = 15;
            }
            if i == 0 && protocol == 15 {
                protocol = 1;
            }
            total_t0_only &= protocol == 0;
            format = out.len();
            out.push(protocol);
        }
    }
    out[1] |= historical.len() as u8;
    out.extend(historical);
    if !total_t0_only {
        out.push(out[1..].iter().fold(0, |a, b| a ^ b));
    }
    out
}

#[test]
fn damaged_answers_to_reset_parse_or_are_refused() {
    let mut r = Rng(0x7816_0003_0001);
    let (mut parsed, mut specific, mut fifteen) = (0, 0, 0);
    for _ in 0..80_000 {
        let mut bytes = atr(&mut r);
        if r.below(3) == 0 {
            r.damage(&mut bytes);
            // a right TCK again, so that the damage is seen by the parser and not by the check alone
            if r.below(2) == 0 && bytes.len() > 2 {
                let last = bytes.len() - 1;
                bytes[last] = bytes[1..last].iter().fold(0, |a, b| a ^ b);
            }
        }
        let Ok(atr) = Atr::parse(&bytes) else {
            continue;
        };
        parsed += 1;
        specific += usize::from(atr.specific_mode().is_some());
        fifteen += usize::from(atr.type_15_bytes().is_some());
        assert!(bytes.len() <= 33 && inside(atr.historical_bytes(), &bytes));
        // every byte is accounted for: TS, T0, the interface bytes, the historical bytes and TCK
        let interface: usize = atr
            .groups()
            .iter()
            .map(|g| [g.ta, g.tb, g.tc, g.td].iter().flatten().count())
            .sum();
        let check = usize::from(atr.tck().is_some());
        assert_eq!(
            bytes.len(),
            2 + interface + atr.historical_bytes().len() + check,
            "{bytes:02X?}"
        );
        assert!(atr.first_protocol() == 15 || atr.protocols().contains(atr.first_protocol()));
        let _ = (atr.starting_parameters(), atr.clock_stop(), atr.spu_use());
        if let Ok(fd) = atr.fi_di() {
            let (guard, t1) = (atr.guard_time(fd), atr.t1_character_guard_time(fd));
            assert!(guard.is_ok() && t1.is_ok());
        }
        let _ = apdu_core::t1::Params::from_atr(&atr);
        if let Ok(h) = Historical::parse(atr.historical_bytes()) {
            assert!(h.objects().count() <= bytes.len());
            for o in h.objects().flatten() {
                assert!(inside(o.value, &bytes));
            }
            let _ = (h.status_indicator(), h.card_capabilities());
            let _ = (h.capability_tables(), h.card_service_data());
        }
    }
    assert!(
        parsed > 30_000 && specific > 2000 && fifteen > 500,
        "{parsed} {specific} {fifteen}"
    );
}

#[test]
fn damaged_frames_round_trip_when_they_parse() {
    let mut r = Rng(0x7816_0005_0001);
    let (mut commands, mut blocks, mut pps) = (0, 0, 0);
    let mut out = vec![0u8; 2000];
    for _ in 0..60_000 {
        let n = [0, 1, 5, 254, 255, 256, 700][r.below(7)];
        let data = r.bytes(n);
        let mut command = Command::new(r.byte(), r.byte(), r.byte(), r.byte()).with_data(&data);
        command.le = [None, Some(1), Some(256), Some(257), Some(65_536)][r.below(5)];
        let form = command.natural_form().unwrap();
        let len = command.encode_into(form, &mut out).unwrap();
        let mut bytes = out[..len].to_vec();
        r.damage(&mut bytes);
        if let Ok((parsed, form)) = Command::parse(&bytes) {
            commands += 1;
            assert!(inside(parsed.data, &bytes));
            let len = parsed.encode_into(form, &mut out).unwrap();
            assert_eq!(out[..len], bytes);
            if len > 1 {
                assert!(parsed.encode_into(form, &mut out[..len - 1]).is_err());
            }
        }

        let n = r.below(255);
        let edc = if r.below(2) == 0 { Edc::Lrc } else { Edc::Crc };
        let mut block = vec![
            r.byte(),
            [0x00, 0x20, 0x40, 0x80, 0xC1, 0xE3][r.below(6)],
            n as u8,
        ];
        block.extend(r.bytes(n));
        r.damage(&mut block);
        match edc {
            Edc::Lrc => block.push(block.iter().fold(0, |a, b| a ^ b)),
            Edc::Crc => block.extend(apdu_core::t1::crc16(&block).to_le_bytes()),
        }
        if let Ok(parsed) = Block::parse(&block, edc) {
            blocks += 1;
            let len = parsed.encode_into(edc, &mut out).unwrap();
            assert_eq!(out[..len], block);
        }

        let mut frame = vec![0xFF, r.byte() & 0x7F];
        for bit in [0x10, 0x20, 0x40] {
            if frame[1] & bit != 0 {
                frame.push(r.byte());
            }
        }
        r.damage(&mut frame);
        frame.push(frame.iter().fold(0, |a, b| a ^ b));
        if let Ok(parsed) = Pps::parse(&frame) {
            pps += 1;
            assert_eq!(parsed.encode()[..parsed.len()], frame[..]);
            // a response is accepted only for the protocol asked for, with no byte it was not sent
            let request = Pps::new(r.below(2) as u8, parsed.pps1(), None, None).unwrap();
            if let Ok(agreed) = request.accepts(&parsed) {
                assert_eq!(agreed.protocol, request.protocol());
                assert!(agreed.pps2.is_none() && agreed.pps3.is_none());
            }
        }
    }
    assert!(
        commands > 30_000 && blocks > 10_000 && pps > 15_000,
        "{commands} {blocks} {pps}"
    );
}

#[test]
fn what_is_split_comes_back_whole() {
    let mut r = Rng(0x7816_0004_0002);
    for _ in 0..3000 {
        let n = r.below(1500);
        let data = r.bytes(n);
        let chunk = 1 + r.below(255);
        let command = Command::new(0, 0xDB, 0x3F, 0xFF)
            .with_data(&data)
            .with_le(256);
        let parts: Vec<_> = Fragmenter::with_chunk_len(command, chunk)
            .unwrap()
            .collect();
        assert_eq!(parts.len(), n.div_ceil(chunk).max(1));
        assert_eq!(
            parts
                .iter()
                .flat_map(|p| p.data)
                .copied()
                .collect::<Vec<_>>(),
            data
        );
        let (last, links) = parts.split_last().unwrap();
        assert!(last.cla == 0 && last.le == Some(256));
        assert!(
            links
                .iter()
                .all(|p| p.cla == 0x10 && p.le.is_none() && p.data.len() == chunk)
        );

        let cla = [0x00, 0x40, 0x80][r.below(3)];
        for kind in [EnvelopeKind::CommandApdu, EnvelopeKind::BerTlv] {
            let Ok(splitter) = EnvelopeSplitter::with_segment_len(cla, kind, &data, chunk) else {
                assert!(kind == EnvelopeKind::BerTlv && cla == 0x80 && n > chunk);
                continue;
            };
            let parts: Vec<_> = splitter.collect();
            assert!(parts.iter().all(|p| p.data.len() <= chunk));
            assert_eq!(
                parts
                    .iter()
                    .flat_map(|p| p.data)
                    .copied()
                    .collect::<Vec<_>>(),
                data
            );
        }
    }
}
