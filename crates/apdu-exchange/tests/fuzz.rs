//! Deterministic pseudo-random event sequences against the sans-IO engines.
//!
//! Not vectors: the events are generated, not taken from the standard or a device. The invariants are that no
//! sequence panics, that a length the engine reports never passes the buffer it was given, and that a run
//! against a card that cooperates, or one that only fails, ends within a bound.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use std::collections::VecDeque;

use apdu_core::t1::{Block, Edc, Params, Pcb, RCode, SKind};
use apdu_core::{Command, StatusWord};
use apdu_exchange::t0::{self, T0Engine, Tpdu};
use apdu_exchange::t0_card::{CardEvent, CardStep, MAX_COMMAND_LEN, T0Card, TX_LEN, Transfer};
use apdu_exchange::t0_driver::{GetResponseLe, T0Driver, T0Options};
use apdu_exchange::t1::{Event, Step, T1Engine, T1Error};
use apdu_exchange::{Chaining, Policy};

/// xorshift64*: no dependency, same sequence on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn flag(&mut self) -> bool {
        (self.next() >> 40) & 1 == 1
    }
}

fn block(edc: Edc, nad: u8, pcb: Pcb, inf: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 270];
    let n = Block { nad, pcb, inf }.encode_into(edc, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn random_pcb(r: &mut Rng) -> (Pcb, Vec<u8>) {
    match r.below(3) {
        0 => {
            let n = if r.below(4) == 0 { r.below(60) } else { 0 } as usize;
            let inf = (0..n).map(|_| r.byte()).collect();
            (
                Pcb::I {
                    ns: r.flag(),
                    more: r.flag(),
                },
                inf,
            )
        }
        1 => (
            Pcb::R {
                nr: r.flag(),
                code: [RCode::Ack, RCode::EdcOrParity, RCode::Other][r.below(3) as usize],
            },
            vec![],
        ),
        _ => {
            let kind = [SKind::Resynch, SKind::Ifs, SKind::Abort, SKind::Wtx][r.below(4) as usize];
            let inf = if kind.has_inf() {
                vec![[0u8, 1, 0x20, 0xFE, 0xFF, r.byte()][r.below(6) as usize]]
            } else {
                vec![]
            };
            (
                Pcb::S {
                    kind,
                    response: r.flag(),
                },
                inf,
            )
        }
    }
}

#[test]
fn t1_engine_survives_arbitrary_events() {
    for seed in 1..400u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let edc = if r.flag() { Edc::Crc } else { Edc::Lrc };
        let ifsc = [1u8, 2, 32, 100, 254][r.below(5) as usize];
        let params = Params {
            ifsc,
            edc,
            ..Params::DEFAULT
        };
        let mut eng = T1Engine::new(params, 0).unwrap();
        let cmd: Vec<u8> = (0..r.below(700)).map(|_| r.byte()).collect();
        let (mut tx, mut out) = ([0u8; 259], [0u8; 300]);
        for _ in 0..3000 {
            let junk;
            let event = match r.below(12) {
                0 => Event::Start,
                1 => Event::StartIfsRequest(r.byte()),
                2 => Event::StartResynch,
                3 => Event::Corrupt,
                4 => Event::Timeout,
                5 => {
                    junk = (0..r.below(20)).map(|_| r.byte()).collect::<Vec<_>>();
                    Event::Received(&junk)
                }
                _ => {
                    let (pcb, inf) = random_pcb(&mut r);
                    junk = block(
                        edc,
                        if r.below(20) == 0 { r.byte() % 0xFF } else { 0 },
                        pcb,
                        &inf,
                    );
                    Event::Received(&junk)
                }
            };
            match eng.step(&cmd, event, &mut tx, &mut out) {
                Ok(Step::Send { len, .. }) => assert!(len <= tx.len()),
                Ok(Step::Done { len }) => assert!(len <= out.len()),
                Ok(Step::WarmReset) | Err(_) => {}
            }
        }
    }
}

/// A card that never answers correctly: every block ends within a bound, then the engine asks for a warm reset.
#[test]
fn t1_engine_terminates_against_a_card_that_only_fails() {
    for seed in 1..200u64 {
        let mut r = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        let mut eng = T1Engine::new(Params::DEFAULT, 0).unwrap();
        let cmd = vec![0xA5u8; r.below(300) as usize + 1];
        let (mut tx, mut out) = ([0u8; 259], [0u8; 300]);
        let mut event = Event::Start;
        let mut ended = false;
        for _ in 0..40 {
            let r1 = eng.step(&cmd, event, &mut tx, &mut out);
            match r1 {
                Ok(Step::WarmReset) | Err(_) => {
                    ended = true;
                    break;
                }
                _ => {}
            }
            event = if r.flag() {
                Event::Timeout
            } else {
                Event::Corrupt
            };
        }
        assert!(
            ended,
            "seed {seed}: a card that only fails never ended the run"
        );
    }
}

/// A well-behaved card: acknowledges chained I-blocks, answers with a chained response. Every IFSC the ATR
/// parser accepts (and the engine's constructor therefore must accept) completes.
#[test]
fn t1_engine_completes_against_a_cooperative_card_for_every_ifsc() {
    for ifsc in 0..=255u8 {
        let params = Params {
            ifsc,
            ..Params::DEFAULT
        };
        let Ok(mut eng) = T1Engine::new(params, 0) else {
            continue;
        };
        let cmd = vec![0x11u8; 700];
        let (mut tx, mut out) = ([0u8; 259], [0u8; 600]);
        let mut event = Event::Start;
        let mut card_ns = false;
        let mut resp_left = 3;
        let mut done = false;
        for _ in 0..2000 {
            let reply = match eng.step(&cmd, event, &mut tx, &mut out) {
                Ok(Step::Send { len, .. }) => {
                    let b = Block::parse(&tx[..len], Edc::Lrc).unwrap();
                    match b.pcb {
                        Pcb::I { ns, more: true } => block(
                            Edc::Lrc,
                            0,
                            Pcb::R {
                                nr: !ns,
                                code: RCode::Ack,
                            },
                            &[],
                        ),
                        Pcb::I { more: false, .. } | Pcb::R { .. } => {
                            let more = resp_left > 1;
                            let ns = card_ns;
                            card_ns = !card_ns;
                            resp_left -= 1;
                            block(Edc::Lrc, 0, Pcb::I { ns, more }, &[0x5A; 20])
                        }
                        Pcb::S { .. } => unreachable!(),
                    }
                }
                Ok(Step::Done { len }) => {
                    assert_eq!(len, 60);
                    done = true;
                    break;
                }
                other => panic!("ifsc {ifsc}: {other:?}"),
            };
            event = Event::Received(Box::leak(reply.into_boxed_slice()));
        }
        assert!(
            done,
            "ifsc {ifsc}: a cooperative card never finished the transaction"
        );
    }
}

#[test]
fn t1_engine_refuses_reserved_ifsc() {
    for ifsc in [0u8, 0xFF] {
        let params = Params {
            ifsc,
            ..Params::DEFAULT
        };
        assert_eq!(
            T1Engine::new(params, 0).unwrap_err(),
            T1Error::InvalidIfs(ifsc)
        );
    }
}

#[test]
fn t0_engine_and_driver_survive_arbitrary_events() {
    for seed in 1..300u64 {
        let mut r = Rng(seed.wrapping_mul(0xA24B_AED4_963E_E407) | 1);
        let data: Vec<u8> = (0..r.below(300)).map(|_| r.byte()).collect();
        let le = [None, Some(1u32), Some(256), Some(257), Some(65_536)][r.below(5) as usize];
        let mut command = Command::new(
            r.byte() & 0x7F,
            [0xA4u8, 0xCB, 0x20, 0xC0, 0xC2][r.below(5) as usize],
            r.byte(),
            r.byte(),
        );
        if r.flag() {
            command = command.with_data(&data);
        }
        if let Some(le) = le {
            command = command.with_le(le);
        }
        let chars = move |r: &mut Rng| -> u8 {
            match r.below(8) {
                0 => 0x60,
                1 => 0x61,
                2 => 0x6C,
                3 => 0x90,
                4 => command.ins,
                5 => !command.ins,
                _ => r.byte(),
            }
        };

        // Engine.
        if let Ok(tpdu) = Tpdu::from_command(&command) {
            let mut eng = T0Engine::new();
            let (mut tx, mut out) = ([0u8; 260], [0u8; 300]);
            let mut event = t0::Event::Start;
            for _ in 0..2000 {
                match eng.step(&tpdu, event, &mut tx, &mut out) {
                    Ok(t0::Step::Send { len }) => assert!(len <= tx.len()),
                    Ok(t0::Step::Done { data_len, .. }) => {
                        assert!(data_len <= out.len());
                        event = t0::Event::Start;
                        continue;
                    }
                    Ok(t0::Step::Receive) => {}
                    Err(_) => {
                        event = t0::Event::Start;
                        continue;
                    }
                }
                event = match r.below(20) {
                    0 => t0::Event::Timeout,
                    1 => t0::Event::Start,
                    _ => t0::Event::Character(chars(&mut r)),
                };
            }
        }

        // Driver, run to its end.
        for le_mode in [GetResponseLe::Sw2, GetResponseLe::MinNeNx] {
            let policy = Policy::DEFAULT
                .with_max_get_response(r.below(6) as usize)
                .with_chaining(if r.below(5) == 0 {
                    Chaining::Never
                } else {
                    Chaining::WhenNeeded
                });
            let opts = T0Options::DEFAULT
                .with_policy(policy)
                .with_get_response_le(le_mode);
            let mut scratch = vec![0u8; if r.flag() { 70_000 } else { 100 }];
            let Ok(mut drv) = T0Driver::new(command, opts, &mut scratch) else {
                continue;
            };
            let (mut tx, mut out) = ([0u8; 260], vec![0u8; r.below(2000) as usize]);
            let mut event = t0::Event::Start;
            let mut steps = 0u32;
            loop {
                steps += 1;
                assert!(steps < 2_000_000, "seed {seed}: the driver did not end");
                match drv.step(event, &mut tx, &mut out) {
                    Ok(t0::Step::Send { len }) => assert!(len <= tx.len()),
                    Ok(t0::Step::Done { data_len, sw }) => {
                        assert!(data_len <= out.len());
                        let _: StatusWord = sw;
                        break;
                    }
                    Ok(t0::Step::Receive) => {}
                    Err(_) => break,
                }
                event = if r.below(500) == 0 {
                    t0::Event::Timeout
                } else {
                    t0::Event::Character(chars(&mut r))
                };
            }
        }
    }
}

/// The characters of the ENVELOPE TPDUs of one extended command: some short of it, some past it, some with a
/// bad 5th byte, a segment of another CLA or an empty one.
fn envelope_characters(r: &mut Rng) -> VecDeque<u8> {
    let nc = [1u16, 2, 200, 252, 300, 600][r.below(6) as usize];
    let mut string = vec![0x00, 0xDB, 0x3F, 0xFF, u8::from(r.below(12) == 0)];
    string.extend(nc.to_be_bytes());
    string.extend((0..nc).map(|_| 0x5A));
    match r.below(5) {
        0 => string.extend([0, 0]),
        1 => string.extend([0, 0, 0]),
        2 => string.truncate(string.len() - 1),
        _ => {}
    }
    let segment = [1usize, 5, 100, 255, 255, 255][r.below(6) as usize];
    let mut characters = VecDeque::new();
    for data in string.chunks(segment) {
        let cla = u8::from(r.below(40) == 0);
        let p3 = if r.below(60) == 0 { 0 } else { data.len() };
        characters.extend([cla, 0xC2, 0, 0, u8::try_from(p3).unwrap()]);
        characters.extend(&data[..p3]);
    }
    characters
}

/// Headers that reach every branch come up often: CLA `00` and `FF`, GET RESPONSE, a refused INS, short P3, and
/// whole ENVELOPE strings.
#[test]
fn t0_card_survives_arbitrary_events_and_buffers() {
    let (mut commands, mut fetched, mut enveloped) = (0, 0, 0);
    for seed in 1..2000u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut card = T0Card::new();
        let mut response = vec![0x90, 0x00];
        let (mut tx, mut command) = ([0; 300], [0; 700]);
        let mut queued = VecDeque::new();
        // The card asks for no character here: it waits for the caller's answer.
        let mut waiting = false;
        for _ in 0..1500 {
            if queued.is_empty() && r.below(60) == 0 {
                queued = envelope_characters(&mut r);
                // From a command boundary, or hardly any string would be read as it was written.
                card.reset();
                waiting = false;
            }
            let pick = |r: &mut Rng, from: &[u8]| {
                let i = r.below(from.len() as u64 + 1) as usize;
                from.get(i).copied().unwrap_or_else(|| r.byte())
            };
            let choice = if queued.is_empty() || waiting || r.below(2000) == 0 {
                r.below(12)
            } else {
                12
            };
            let event = match choice {
                0 => CardEvent::Transfer(
                    [
                        Transfer::Incoming,
                        Transfer::IncomingThenOutgoing,
                        Transfer::Outgoing,
                    ][r.below(3) as usize],
                ),
                1 => CardEvent::Refuse(StatusWord(r.next() as u16)),
                2 => CardEvent::Respond,
                3 => CardEvent::Null,
                12 => CardEvent::Character(queued.pop_front().unwrap()),
                _ => CardEvent::Character(pick(&mut r, &[0x00, 0xC0, 0xC2, 0x01, 0x02, 0x00])),
            };
            if event == CardEvent::Respond && r.below(4) > 0 {
                let n = [0, 1, 2, 40, 256, 700][r.below(6) as usize];
                response = vec![0xA5; n];
                response.extend([pick(&mut r, &[0x90, 0x61, 0x6C, 0x69, 0x62]), r.byte()]);
                response.truncate(if r.below(10) == 0 { 1 } else { n + 2 });
            }
            let tx_len = if r.below(10) == 0 {
                r.below(5) as usize
            } else {
                TX_LEN
            };
            let room = match r.below(200) {
                0..10 => r.below(8) as usize,
                10 => 261,
                _ => 700,
            };
            let step = card.step(event, &response, &mut tx[..tx_len], &mut command[..room]);
            match step {
                Ok(CardStep::Send { len }) => {
                    assert!(len <= tx_len, "seed {seed}");
                    fetched += usize::from(len > 3);
                }
                Ok(CardStep::Command { len }) => {
                    assert!(len <= room, "seed {seed}");
                    commands += 1;
                    enveloped += usize::from(len > MAX_COMMAND_LEN);
                }
                Ok(CardStep::Receive | CardStep::Header(_)) | Err(_) => {}
            }
            // A character refused for a short buffer is offered again.
            if let (12, Err(_), CardEvent::Character(c)) = (choice, step, event) {
                queued.push_front(c);
            }
            match step {
                Ok(CardStep::Header(_) | CardStep::Command { .. }) => waiting = true,
                Ok(CardStep::Send { .. } | CardStep::Receive) if event != CardEvent::Null => {
                    waiting = false;
                }
                _ => {}
            }
        }
    }
    // The sweep is worth something only if it gets through commands and fetches.
    assert!(
        commands > 1000 && fetched > 100 && enveloped > 100,
        "{commands} {fetched} {enveloped}"
    );
}
