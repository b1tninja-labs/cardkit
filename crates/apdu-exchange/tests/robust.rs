//! Deterministic pseudo-random cards and transports behind `exchange`, the logical channel record and the
//! PPS engine. The T=0, T=1 and card-side engines are run by `fuzz.rs`, `t1_card.rs` and `t0_engine.rs`.
//! No new dependency.
//!
//! Not vectors. Checked: no panic; every command sent parses and fits the transport; a successful exchange
//! writes nothing to the output after the response data; every exchange ends within a bound; against a card
//! that follows the protocol, the card gets the command and the host gets the response, whole, or the one
//! error that the limits of the case call for.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use apdu_core::{Class, Command, Pps, Response, StatusWord};
use apdu_exchange::pps::{PpsEvent, PpsExchange, PpsStep};
use apdu_exchange::{
    Buffers, Capabilities, Chaining, Error, LogicalChannels, Oversize, Policy, Transmit, WrongLe,
    exchange, exchange_tracked,
};

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn seeded(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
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
}

/// The most APDUs one exchange of this file may send: the longest command in the shortest pieces, and the
/// most GET RESPONSE commands a policy here allows.
const BOUND: usize = 2000;

/// A card that follows the protocol, or one that answers anything.
struct Card {
    rng: Rng,
    caps: Capabilities,
    hostile: bool,
    sent: usize,
    /// Data of the chain being received.
    chain: Vec<u8>,
    envelope: Vec<u8>,
    /// The command the card took whole.
    took: Vec<u8>,
    /// The response data, and how much of it has gone.
    response: Vec<u8>,
    gone: usize,
    /// Answer the next command whose Le is above the available length `6Cxx`.
    exact_le: bool,
    /// How often it did.
    refused_le: usize,
}

impl Card {
    /// The next part of the response, `ne` and 256 bytes at most, with `9000` or `61xx`.
    fn part(&mut self, ne: usize, out: &mut [u8]) -> usize {
        let n = ne
            .min(256)
            .min(self.response.len() - self.gone)
            .min(self.caps.max_response.min(out.len()) - 2);
        let data = &self.response[self.gone..self.gone + n];
        self.gone += n;
        let left = self.response.len() - self.gone;
        let sw = match left {
            0 => [0x90, 0x00],
            1..=255 => [0x61, left as u8],
            _ => [0x61, 0x00],
        };
        out[..n].copy_from_slice(data);
        out[n..n + 2].copy_from_slice(&sw);
        n + 2
    }

    /// `6Cxx` instead of the response, once, when asked to and `ne` is more than the at most 256 bytes there
    /// are. The command has not run then: the caller undoes what it had gathered.
    fn wrong_le(&mut self, ne: usize, out: &mut [u8]) -> bool {
        let there = self.response.len();
        if !self.exact_le || !(1..=256).contains(&there) || ne <= there {
            return false;
        }
        self.exact_le = false;
        self.refused_le += 1;
        out[..2].copy_from_slice(&[0x6C, there as u8]);
        true
    }

    fn anything(&mut self, out: &mut [u8]) -> Result<usize, ()> {
        let r = &mut self.rng;
        match r.below(40) {
            0 => return Err(()),
            1 => return Ok(out.len() + 1 + r.below(100)),
            2 => return Ok(r.below(2)),
            _ => {}
        }
        let n = [0, 1, 17, 256, 400][r.below(5)].min(out.len().saturating_sub(2));
        let sw = match r.below(8) {
            0..=2 => [0x61, r.byte()],
            3 => [0x6C, r.byte()],
            4 => [r.byte(), r.byte()],
            _ => [0x90, 0x00],
        };
        for b in &mut out[..n] {
            *b = r.byte();
        }
        let end = (n + 2).min(out.len());
        out[n..end].copy_from_slice(&sw[..end - n]);
        Ok(end)
    }
}

impl Transmit for Card {
    type Error = ();

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, ()> {
        self.sent += 1;
        assert!(self.sent < BOUND, "the exchange does not end");
        assert!(command.len() <= self.caps.max_command);
        let (c, _) = Command::parse(command).expect("what is sent parses");
        if self.hostile {
            return self.anything(response);
        }
        let ne = c.le.map_or(0, |le| le as usize);
        let mut data = c.data.to_vec();
        match c.ins {
            0xC0 => return Ok(self.part(ne, response)),
            0xC2 => {
                let before = self.envelope.len();
                self.envelope.extend_from_slice(&data);
                // the ENVELOPE chain ends with the segment that completes the command APDU inside it
                let Ok((inner, _)) = Command::parse(&self.envelope) else {
                    response[..2].copy_from_slice(&[0x90, 0x00]);
                    return Ok(2);
                };
                let whole = c.le.is_some() || inner.le.is_none();
                if !whole {
                    response[..2].copy_from_slice(&[0x90, 0x00]);
                    return Ok(2);
                }
                let inner_le = inner.le.map_or(0, |le| le as usize);
                let took = inner.data.to_vec();
                // The host corrects the Le of the last ENVELOPE, not the one inside it.
                if self.wrong_le(ne, response) {
                    self.envelope.truncate(before);
                    return Ok(2);
                }
                self.took = took;
                return Ok(self.part(inner_le, response));
            }
            _ if c.cla & 0x10 != 0 => {
                self.chain.append(&mut data);
                response[..2].copy_from_slice(&[0x90, 0x00]);
                return Ok(2);
            }
            _ => {}
        }
        if self.wrong_le(ne, response) {
            return Ok(2);
        }
        self.took = std::mem::take(&mut self.chain);
        self.took.append(&mut data);
        Ok(self.part(ne, response))
    }
}

fn caps(r: &mut Rng) -> Capabilities {
    let mut caps = if r.below(2) == 0 {
        Capabilities::SHORT_APDU
    } else {
        Capabilities::EXTENDED_APDU
    };
    if r.below(3) == 0 {
        caps = caps.with_max_command([0, 4, 5, 6, 12, 64, 261, 300][r.below(8)]);
    }
    caps
}

fn policy(r: &mut Rng) -> Policy {
    Policy::DEFAULT
        .with_chaining(if r.below(8) == 0 {
            Chaining::Never
        } else {
            Chaining::WhenNeeded
        })
        .with_oversize(if r.below(3) == 0 {
            Oversize::Envelope
        } else {
            Oversize::Chain
        })
        .with_wrong_le(if r.below(4) == 0 {
            WrongLe::Report
        } else {
            WrongLe::Resend
        })
        .with_max_get_response([0, 1, 8, 256][r.below(4)])
        .with_chain_chunk_len([0, 1, 7, 255, 255, 255, 4096, 65_535][r.below(8)])
}

#[test]
#[allow(clippy::too_many_lines)] // one loop: a case, then every outcome
fn a_card_that_follows_the_protocol_gets_the_command_and_gives_the_response_whole() {
    let (mut done, mut split, mut enveloped, mut long) = (0, 0, 0, 0);
    let (mut resent, mut reported, mut errors) = (0, 0, [0; 5]);
    let (mut tx, mut rx) = (vec![0u8; 70_000], vec![0u8; 70_000]);
    for seed in 1..=8000u64 {
        let mut r = Rng::seeded(seed);
        let caps = caps(&mut r);
        let policy = policy(&mut r);
        let n = [0, 1, 10, 255, 256, 700, 1500][r.below(7)];
        let data = r.bytes(n);
        let le = [1, 256, 257, 2000][r.below(4)];
        let n = [0, 2, 256, 700, 1500][r.below(5)].min(le);
        // Case 4 or case 2: a response longer than a part is fetched only when the command asked for it.
        let command = if data.is_empty() {
            Command::new(0, 0xDA, 1, 2).with_le(le as u32)
        } else {
            Command::new(0, 0xDA, 1, 2)
                .with_data(&data)
                .with_le(le as u32)
        };
        let mut card = Card {
            rng: Rng::seeded(seed ^ 1),
            caps,
            hostile: false,
            sent: 0,
            chain: Vec::new(),
            envelope: Vec::new(),
            took: Vec::new(),
            response: r.bytes(n),
            gone: 0,
            exact_le: r.below(2) == 0,
            refused_le: 0,
        };
        let size = [0, 100, 3000, 3000, 3000][r.below(5)];
        let mut out = vec![0xEE; size + 8];
        let result = exchange(
            &mut card,
            &command,
            &policy,
            Buffers {
                command: &mut tx,
                response: &mut rx,
            },
            &mut out[..size],
        )
        .map(|a| (a.data.to_vec(), a.status));
        let ctx = format!("seed {seed}: {caps:?} {policy:?}");
        let (got, status) = match result {
            Ok(answer) => answer,
            // Nothing else is an error against this card: no transport failure, no second 6Cxx, no parse error.
            Err(error) => {
                let kind = match error {
                    Error::OutputFull { capacity } => {
                        assert!(capacity == size && card.response.len() > size, "{ctx}");
                        0
                    }
                    Error::GetResponseLimit { limit } => {
                        assert!(limit == policy.max_get_response, "{ctx}");
                        assert!(card.gone < card.response.len(), "{ctx}");
                        1
                    }
                    // the refusals that come before the first byte is sent
                    Error::ChainingNotAllowed { .. } => {
                        assert!(
                            policy.chaining == Chaining::Never && card.sent == 0,
                            "{ctx}"
                        );
                        2
                    }
                    Error::CommandTooLarge { needed, max } => {
                        assert!(max == caps.max_command && needed > max, "{ctx}");
                        assert!(card.sent == 0, "{ctx}");
                        3
                    }
                    // an Le above 256 where only short fields go, or a chunk of 0 where a chain is needed
                    Error::Apdu(e) => {
                        let zero_chunk = policy.chain_chunk_len == 0
                            && matches!(e, apdu_core::Error::InvalidChunkLen { len: 0 });
                        assert!(zero_chunk || !caps.extended && le > 256, "{ctx}: {e:?}");
                        assert!(card.sent == 0, "{ctx}");
                        4
                    }
                    other => panic!("{ctx}: {other:?}"),
                };
                errors[kind] += 1;
                continue;
            }
        };
        assert!(
            out[got.len()..size].iter().all(|&b| b == 0xEE),
            "{ctx}: written after the response"
        );
        if status != StatusWord::SUCCESS {
            // only a 6Cxx the policy hands to the caller
            assert_eq!(policy.wrong_le, WrongLe::Report, "{ctx}: {status:?}");
            assert_eq!(
                status.0,
                0x6C00 | (card.response.len() as u16 & 0xFF),
                "{ctx}"
            );
            assert!(card.refused_le == 1 && got.is_empty(), "{ctx}");
            reported += 1;
            continue;
        }
        resent += card.refused_le;
        assert_eq!(card.took, data, "seed {seed}: {caps:?} {policy:?}");
        assert_eq!(got, card.response, "seed {seed}: {caps:?} {policy:?}");
        done += 1;
        split += usize::from(card.sent > 1 && !data.is_empty());
        enveloped += usize::from(!card.envelope.is_empty());
        long += usize::from(got.len() > 256);
    }
    assert!(
        done > 3000 && split > 500 && enveloped > 200 && long > 200,
        "{done} {split} {enveloped} {long}"
    );
    assert!(
        resent > 200 && reported > 50 && errors.iter().all(|&n| n > 20),
        "{resent} {reported} {errors:?}"
    );
}

#[test]
fn a_card_that_answers_anything_ends_the_exchange_and_only_select_and_manage_channel_move_channels()
{
    let (mut done, mut failed, mut opened) = (0, 0, 0);
    let (mut tx, mut rx) = (vec![0u8; 70_000], vec![0u8; 70_000]);
    for seed in 1..=3000u64 {
        let mut r = Rng::seeded(seed);
        let mut card = Card {
            rng: Rng::seeded(seed ^ 2),
            caps: caps(&mut r),
            hostile: true,
            sent: 0,
            chain: Vec::new(),
            envelope: Vec::new(),
            took: Vec::new(),
            response: Vec::new(),
            gone: 0,
            exact_le: false,
            refused_le: 0,
        };
        let policy = policy(&mut r);
        let mut channels = LogicalChannels::new();
        for _ in 0..30 {
            card.sent = 0;
            let cla = [0x00, 0x01, 0x03, 0x10, 0x40, 0x4F, 0x80, r.byte()][r.below(8)];
            let ins = [0xA4, 0x70, 0x70, 0xB0, r.byte()][r.below(5)];
            let p1 = [0x00, 0x80, r.byte()][r.below(3)];
            let p2 = [0, 1, 3, 19, 20, r.byte()][r.below(6)];
            let n = [0, 0, 1, 300][r.below(4)];
            let data = r.bytes(n);
            let mut command = Command::new(cla, ins, p1, p2).with_data(&data);
            command.le = [None, Some(1), Some(256), Some(70_000)][r.below(4)];
            let size = [0, 1, 40, 5000][r.below(4)];
            let mut out = vec![0xEE; size + 8];
            let buffers = Buffers {
                command: &mut tx[..[5, 300, 70_000][r.below(3)]],
                response: &mut rx[..[1, 2, 300, 70_000][r.below(4)]],
            };
            // SELECT and MANAGE CHANNEL: nothing else opens or closes a channel
            let moves_channels = command.ins == 0xA4 || command.ins == 0x70;
            let before = channels;
            // a command buffer too short for what the transport takes is an error, not a panic
            let result = exchange_tracked(
                &mut channels,
                &mut card,
                &command,
                &policy,
                buffers,
                &mut out[..size],
            );
            match result.map(|a| a.data.len()) {
                Ok(len) => {
                    assert!(
                        out[len..size].iter().all(|&b| b == 0xEE),
                        "seed {seed}: written after the response"
                    );
                    done += 1;
                }
                Err(_) => failed += 1,
            }
            assert!(channels.is_open(0), "seed {seed}: the basic channel closed");
            assert!(moves_channels || channels == before, "seed {seed}");
            opened += usize::from((1..20).any(|c| channels.is_open(c)));
            // record alone, with any response at all
            let n = r.below(3);
            let data = r.bytes(n);
            let before = channels;
            channels.record(
                &command,
                &Response {
                    data: &data,
                    status: StatusWord(if r.below(2) == 0 { 0x9000 } else { 0x6A81 }),
                },
            );
            assert!(channels.is_open(0), "seed {seed}");
            assert!(moves_channels || channels == before, "seed {seed}");
            let _ = (channels.check(&command), Class::decode(cla).channel());
        }
    }
    assert!(
        done > 10_000 && failed > 10_000 && opened > 1000,
        "{done} {failed} {opened}"
    );
}

#[test]
fn the_pps_engine_ends_within_six_characters_whatever_arrives() {
    let (mut proceeded, mut deactivated) = (0, 0);
    let mut r = Rng::seeded(7816);
    for _ in 0..60_000 {
        let t = r.below(16) as u8;
        let request = Pps::new(
            t,
            (r.below(2) == 0).then(|| [0x11, 0x13, 0x96, r.byte()][r.below(4)]),
            (r.below(4) == 0).then(|| r.byte()),
            (r.below(4) == 0).then(|| r.byte()),
        )
        .unwrap();
        let mut engine = PpsExchange::new(request);
        let mut tx = [0u8; 6];
        let short = r.below(10) == 0;
        let room = if short { r.below(3) } else { 6 };
        let Ok(PpsStep::Send { len }) = engine.step(PpsEvent::Start, &mut tx[..room]) else {
            assert!(short);
            continue;
        };
        // the request echoed, then damaged, lengthened or replaced
        let mut reply = tx[..len].to_vec();
        match r.below(6) {
            0 => {
                let at = r.below(reply.len());
                reply[at] ^= 1 << r.below(8);
            }
            1 => reply.truncate(r.below(reply.len())),
            2 => {
                let n = r.below(12);
                reply = r.bytes(n);
                if let Some(first) = reply.first_mut() {
                    *first = 0xFF;
                }
            }
            _ => {}
        }
        reply.extend([0; 6]);
        let mut used = 0;
        for c in reply {
            let event = match r.below(60) {
                0 => PpsEvent::Corrupt,
                1 => PpsEvent::Timeout,
                2 => PpsEvent::Start,
                _ => PpsEvent::Character(c),
            };
            match engine.step(event, &mut tx) {
                Ok(PpsStep::Receive) => used += 1,
                Ok(PpsStep::Proceed(agreed)) => {
                    assert_eq!(agreed.protocol, t);
                    proceeded += 1;
                    break;
                }
                Ok(PpsStep::Deactivate(_)) => {
                    deactivated += 1;
                    break;
                }
                Ok(other) => panic!("{other:?}"),
                Err(_) => {}
            }
            assert!(used < 6, "more than a PPS frame was read");
        }
        assert!(engine.step(PpsEvent::Character(0xFF), &mut tx).is_err());
    }
    assert!(
        proceeded > 10_000 && deactivated > 10_000,
        "{proceeded} {deactivated}"
    );
}
