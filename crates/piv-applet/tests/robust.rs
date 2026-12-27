//! Deterministic pseudo-random command sequences against the applet. No new dependency.
//!
//! Not vectors: every command is constructed, most from a valid SELECT, VERIFY, GENERAL AUTHENTICATE (whole
//! or chained), GET DATA or GET RESPONSE and then, some of the time, damaged. The test keeps its own model of
//! the security status from what it sends and is answered, and checks after every command:
//!
//! * no panic; the response fits the buffer, the buffer after it is untouched, and it ends in a status word;
//! * an error is only `BufferTooSmall`, writes nothing, and leaves the state as it was and the backend uncalled;
//! * the backend is called only with the application selected and the PIN state the key asks for;
//! * the security status and the retry counter after every command are what SP 800-73-5 Part 2 §3.2.1 says:
//!   only the right PIN verifies; a wrong one, verified before or not, costs exactly one retry and ends the
//!   status; a blocked PIN stays blocked; no other command moves either;
//! * a response fetched with GET RESPONSE is the whole response of the operation that made it.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use std::collections::VecDeque;

use apdu_core::Error;
use piv_applet::{KeyBackend, KeyError, PivApplet};
use piv_model::{AlgorithmId, DataObject, KeyRef, MechanismId, PIV_AID, PIV_AID_TRUNCATED};

const RETRIES: u8 = 4;
const PIN: [u8; 8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF];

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
    fn pick(&mut self, from: &[u8]) -> u8 {
        from[self.below(from.len())]
    }
}

/// A backend that records what it was asked and answers as the generator says: a result of the length the
/// applet expects, a shorter one, an impossible one or an error.
struct Mock {
    rng: Rng,
    calls: Vec<KeyRef>,
    /// The result of the last successful call.
    last: Vec<u8>,
}

impl Mock {
    fn answer(&mut self, out: &mut [u8]) -> Result<usize, KeyError> {
        match self.rng.below(12) {
            0 => Err([
                KeyError::NoKey,
                KeyError::Algorithm,
                KeyError::Unsupported,
                KeyError::InvalidInput,
                KeyError::Failed,
            ][self.rng.below(5)]),
            1 => Ok(out.len() + 1 + self.rng.below(1000)),
            2 => Ok(0),
            n => {
                let len = if n == 3 {
                    1 + self.rng.below(out.len())
                } else {
                    out.len()
                };
                let start = self.rng.byte();
                for (i, b) in out.iter_mut().enumerate() {
                    *b = start.wrapping_add(i as u8);
                }
                self.last = out[..len].to_vec();
                Ok(len)
            }
        }
    }
}

impl KeyBackend for Mock {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        panic!("GENERATE is not reachable without an administrator")
    }

    fn sign(
        &mut self,
        key: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls.push(key);
        self.answer(out)
    }

    fn agree(
        &mut self,
        key: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls.push(key);
        self.answer(out)
    }
}

fn len_field(n: usize) -> Vec<u8> {
    let [.., high, low] = n.to_be_bytes();
    match n {
        0..=0x7F => vec![low],
        0x80..=0xFF => vec![0x81, low],
        _ => vec![0x82, high, low],
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len_field(value.len()));
    out.extend_from_slice(value);
    out
}

fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Vec<u8> {
    let mut a = vec![cla, ins, p1, p2];
    if data.len() > 255 {
        a.push(0);
        a.extend((data.len() as u16).to_be_bytes());
        a.extend_from_slice(data);
        if let Some(le) = le {
            a.extend([0, le]);
        }
        return a;
    }
    if !data.is_empty() {
        a.push(data.len() as u8);
        a.extend_from_slice(data);
    }
    a.extend(le);
    a
}

/// One GENERAL AUTHENTICATE that the applet accepts from a card with the PIN verified, as one command or a
/// chain of them.
fn authenticate(r: &mut Rng) -> Vec<Vec<u8>> {
    let establishment = r.below(3) == 0;
    let p2 = if establishment {
        r.pick(&[0x9D, 0x82, 0x95])
    } else {
        r.pick(&[0x9A, 0x9C, 0x9E])
    };
    let p1 = r.pick(&[0x07, 0x05, 0x11, 0x14]);
    let (tag, len) = match (p1, establishment) {
        (0x07, _) => (0x81, 256),
        (0x05, _) => (0x81, 384),
        (0x11, true) => (0x85, 65),
        (_, true) => (0x85, 97),
        (0x11, false) => (0x81, 32),
        (_, false) => (0x81, 48),
    };
    let mut value = vec![0x04; len];
    for b in value.iter_mut().skip(1) {
        *b = r.byte();
    }
    let mut inner = vec![0x82, 0x00];
    inner.extend(tlv(tag, &value));
    let data = tlv(0x7C, &inner);
    let le = if r.below(5) == 0 { r.byte() } else { 0 };
    if data.len() > 255 && r.below(6) == 0 || data.len() <= 255 && r.below(4) != 0 {
        return vec![apdu(0, 0x87, p1, p2, &data, Some(le))];
    }
    let chunk = if r.below(2) == 0 {
        255
    } else {
        40 + r.below(216)
    };
    let pieces: Vec<&[u8]> = data.chunks(chunk).collect();
    let n = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let last = i + 1 == n;
            apdu(
                if last { 0x00 } else { 0x10 },
                0x87,
                p1,
                p2,
                piece,
                last.then_some(le),
            )
        })
        .collect()
}

fn generate_commands(r: &mut Rng) -> Vec<Vec<u8>> {
    let one = match r.below(20) {
        0 => {
            let aid: &[u8] = if r.below(4) == 0 {
                &PIV_AID_TRUNCATED
            } else {
                &PIV_AID
            };
            apdu(0, 0xA4, 0x04, 0, aid, Some(0))
        }
        1..=3 => apdu(0, 0x20, 0, 0x80, &PIN, None),
        4 => {
            let mut wrong = PIN;
            wrong[r.below(6)] = b'7' + r.below(3) as u8;
            apdu(0, 0x20, 0, 0x80, &wrong, None)
        }
        5 => apdu(
            0,
            0x20,
            if r.below(2) == 0 { 0xFF } else { 0 },
            0x80,
            &[],
            None,
        ),
        6..=12 => return authenticate(r),
        13 | 14 => apdu(
            0,
            0xC0,
            0,
            0,
            &[],
            Some(if r.below(2) == 0 { 0 } else { r.byte() }),
        ),
        15 => {
            let tag = r.pick(&[0x02, 0x05, 0x07, 0x08, 0x09]);
            apdu(0, 0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, tag], Some(0))
        }
        16 => apdu(0, 0x47, 0, 0x9A, &[0xAC, 0x03, 0x80, 0x01, 0x11], Some(0)),
        17 => {
            // Any header the applet knows, over any short data.
            let data: Vec<u8> = (0..r.below(20)).map(|_| r.byte()).collect();
            apdu(
                r.pick(&[0x00, 0x10, 0x01, 0x0C, 0x80, 0xFF]),
                r.pick(&[0xA4, 0xCB, 0x20, 0x87, 0x47, 0xC0, 0x24, 0x2C, 0xDB]),
                r.pick(&[0x00, 0x04, 0x07, 0x11, 0x27, 0x3F, 0xFF]),
                r.pick(&[0x00, 0x04, 0x80, 0x82, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0xFF]),
                &data,
                (r.below(2) == 0).then_some(0),
            )
        }
        _ => (0..r.below(12)).map(|_| r.byte()).collect(),
    };
    vec![one]
}

/// Flips, cuts, extends or misstates a length.
fn damage(r: &mut Rng, command: &mut Vec<u8>) {
    if command.is_empty() {
        return;
    }
    let at = r.below(command.len());
    match r.below(5) {
        0 => command[at] ^= 1 << r.below(8),
        1 => command.truncate(at),
        2 => command.push(r.byte()),
        3 => command[at] = r.pick(&[0x00, 0x01, 0x7F, 0x80, 0x81, 0x82, 0xFF]),
        _ if command.len() > 4 => command[4] = command[4].wrapping_add(r.byte() % 5),
        _ => command[at] = r.byte(),
    }
}

/// The security status as the test sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Model {
    verified: bool,
    /// The last thing that happened, chain links apart, was a successful VERIFY.
    fresh: bool,
    retries: u8,
}

/// What `command` must leave behind: the security status, the retry counter and, where VERIFY answers it, the
/// status word. SP 800-73-5 Part 2 §3.2.1 and §3.2.1.1; of the two words they allow a badly formed PIN, the
/// applet's `6A 80`, which changes nothing.
fn verify_rule(command: &[u8], selected: bool, model: Model) -> (bool, u8, Option<[u8; 2]>) {
    let unchanged = |sw| (model.verified, model.retries, sw);
    let Ok((cmd, _)) = apdu_core::Command::parse(command) else {
        return unchanged(None);
    };
    if cmd.cla != 0x00 || cmd.ins != 0x20 || cmd.p2 != 0x80 || !selected {
        return unchanged(None);
    }
    match cmd.p1 {
        0xFF if cmd.data.is_empty() => (false, model.retries, Some([0x90, 0x00])),
        0x00 if cmd.data.is_empty() => unchanged(Some(if model.verified {
            [0x90, 0x00]
        } else {
            [0x63, 0xC0 | model.retries]
        })),
        0x00 if model.retries == 0 => unchanged(Some([0x69, 0x83])),
        0x00 => {
            // §2.4.3: eight bytes, six to eight digits, then `FF`
            let digits = cmd.data.iter().take_while(|b| b.is_ascii_digit()).count();
            let padding = cmd.data.iter().skip(digits).all(|&b| b == 0xFF);
            if cmd.data.len() != 8 || digits < 6 || !padding {
                unchanged(Some([0x6A, 0x80]))
            } else if cmd.data == PIN {
                (true, RETRIES, Some([0x90, 0x00]))
            } else {
                let left = model.retries - 1;
                (false, left, Some([0x63, 0xC0 | left]))
            }
        }
        _ => unchanged(None),
    }
}

#[derive(Default)]
struct Reached {
    calls: [usize; 4],
    long_responses: usize,
    blocked: usize,
    refused_unverified: usize,
    too_small: usize,
    wrong_while_verified: usize,
}

#[test]
#[allow(clippy::too_many_lines)] // one loop: a command, then every invariant
fn arbitrary_command_sequences_never_reach_a_key_without_its_pin_state() {
    let chuid = [0x5A; 700];
    let small = [0x33; 40];
    let mut reached = Reached::default();
    for seed in 1..=1500u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let objects: [(DataObject, &[u8]); 1] = [(DataObject::CardCapability, &small)];
        let mut applet = PivApplet::new()
            .with_pin(&PIN[..6], RETRIES)
            .unwrap()
            .with_chuid(&chuid)
            .unwrap()
            .with_objects(&objects)
            .unwrap()
            .with_backend(Mock {
                rng: Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1),
                calls: Vec::new(),
                last: Vec::new(),
            });
        let mut model = Model {
            verified: false,
            fresh: false,
            retries: RETRIES,
        };
        let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
        // The response being read out: what has arrived, and what it must come to.
        let mut reading: Option<(Vec<u8>, Vec<u8>)> = None;
        // Most runs start where the deep paths are.
        if r.below(4) != 0 {
            queue.push_back(apdu(0, 0xA4, 0x04, 0, &PIV_AID, Some(0)));
            queue.push_back(apdu(0, 0x20, 0, 0x80, &PIN, None));
        }
        for step in 0..120 {
            if r.below(200) == 0 {
                applet.reset();
                (model.verified, model.fresh, reading) = (false, false, None);
                assert!(!applet.is_selected() && !applet.is_pin_verified());
            }
            if queue.is_empty() {
                queue.extend(generate_commands(&mut r));
            }
            // Something else sometimes comes between the links of a chain.
            if queue.len() > 1 && r.below(10) == 0 {
                for c in generate_commands(&mut r).into_iter().rev() {
                    queue.push_front(c);
                }
            }
            let mut command = queue.pop_front().unwrap();
            if r.below(12) == 0 {
                damage(&mut r, &mut command);
            }
            let size = if r.below(30) == 0 { r.below(258) } else { 258 };
            let mut out = vec![0xEE; size];
            let selected = applet.is_selected();
            let calls = applet.backend().calls.len();
            let ctx = format!("seed {seed} step {step} {command:02X?}");

            let result = applet.process(&command, &mut out);

            let n = match result {
                Ok(n) => n,
                Err(e) => {
                    assert!(matches!(e, Error::BufferTooSmall { .. }), "{ctx}: {e:?}");
                    assert_eq!(applet.is_selected(), selected, "{ctx}");
                    assert_eq!(applet.is_pin_verified(), model.verified, "{ctx}");
                    assert_eq!(applet.pin_retries_left(), Some(model.retries), "{ctx}");
                    assert_eq!(applet.backend().calls.len(), calls, "{ctx}");
                    assert!(out.iter().all(|&b| b == 0xEE), "{ctx}: written on error");
                    reached.too_small += 1;
                    continue;
                }
            };
            assert!((2..=size.min(258)).contains(&n), "{ctx}: {n} of {size}");
            assert!(
                out[n..].iter().all(|&b| b == 0xEE),
                "{ctx}: written after the response"
            );
            let (data, sw) = (&out[..n - 2], [out[n - 2], out[n - 1]]);
            assert!(matches!(sw[0] >> 4, 0x6 | 0x9), "{ctx}: {sw:02X?}");
            let ok = sw == [0x90, 0x00];

            // The backend: at most one call, and only in the state its key asks for.
            let new = &applet.backend().calls[calls..];
            assert!(new.len() <= 1, "{ctx}");
            if let Some(&key) = new.first() {
                assert!(selected, "{ctx}: a key used with nothing selected");
                let kind = match key.value() {
                    0x9E => 0,
                    0x9C => {
                        assert!(model.verified && model.fresh, "{ctx}: 9C without VERIFY");
                        1
                    }
                    0x9A => {
                        assert!(model.verified, "{ctx}: 9A without the PIN");
                        2
                    }
                    0x9D | 0x82..=0x95 => {
                        assert!(model.verified, "{ctx}: key management without the PIN");
                        3
                    }
                    other => panic!("{ctx}: the backend was asked for key {other:02X}"),
                };
                reached.calls[kind] += 1;
            }
            if command.get(1) == Some(&0x87) && sw == [0x69, 0x82] {
                reached.refused_unverified += 1;
            }

            // VERIFY, the only thing that changes the counter or sets the status.
            let (verified, retries, word) = verify_rule(&command, selected, model);
            assert_eq!(applet.is_pin_verified(), verified, "{ctx}: security status");
            assert_eq!(applet.pin_retries_left(), Some(retries), "{ctx}: retries");
            if let Some(word) = word {
                assert_eq!(sw, word, "{ctx}");
            }
            reached.wrong_while_verified += usize::from(model.verified && retries < model.retries);
            reached.blocked += usize::from(model.retries == 0);
            let presented = apdu_core::Command::parse(&command)
                .is_ok_and(|(c, _)| c.ins == 0x20 && c.data == PIN);
            let link = command.first() == Some(&0x10) && command.get(1) == Some(&0x87) && ok;
            model.fresh = (ok && presented) || (link && model.fresh);
            model.verified = applet.is_pin_verified();
            model.retries = retries;

            // The response, whole or in parts.
            let get_response = command.get(1) == Some(&0xC0);
            if let Some(&_) = new.first() {
                reading = None;
                if ok || sw[0] == 0x61 {
                    let expected = tlv(0x7C, &tlv(0x82, &applet.backend().last));
                    reading = Some((Vec::new(), expected));
                }
            }
            if let Some((mut got, expected)) = reading.take() {
                // Any other command drops what was not fetched.
                if !new.is_empty() || get_response && (ok || sw[0] == 0x61) {
                    got.extend_from_slice(data);
                    if ok {
                        assert_eq!(got, expected, "{ctx}");
                        reached.long_responses += usize::from(expected.len() > 256);
                    } else {
                        assert!(got.len() < expected.len(), "{ctx}");
                        assert!(expected.starts_with(&got), "{ctx}");
                        // Go on reading, most of the time.
                        if r.below(8) != 0 {
                            queue.push_front(apdu(0, 0xC0, 0, 0, &[], Some(sw[1])));
                        }
                        reading = Some((got, expected));
                    }
                } else if get_response {
                    // Refused: what is pending stays.
                    reading = Some((got, expected));
                }
            }
        }
    }
    // Only worth its name if the deep paths are taken in quantity.
    assert!(
        reached.calls.iter().all(|&n| n > 300)
            && reached.long_responses > 300
            && reached.blocked > 300
            && reached.refused_unverified > 300
            && reached.too_small > 100
            && reached.wrong_while_verified > 100,
        "calls {:?} long {} blocked {} unverified {} small {} wrong while verified {}",
        reached.calls,
        reached.long_responses,
        reached.blocked,
        reached.refused_unverified,
        reached.too_small,
        reached.wrong_while_verified
    );
}
