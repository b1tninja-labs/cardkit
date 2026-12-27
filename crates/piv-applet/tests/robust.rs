//! Deterministic pseudo-random command sequences against the applet. No new dependency.
//!
//! Not vectors: every command is constructed, most from a valid SELECT, VERIFY, CHANGE REFERENCE DATA, RESET
//! RETRY COUNTER, GENERAL AUTHENTICATE (whole or chained), GET DATA or GET RESPONSE and then, some of the time,
//! damaged. The test keeps its own model of
//! the security status from what it sends and is answered, and checks after every command:
//!
//! * no panic; the response fits the buffer, the buffer after it is untouched, and it ends in a status word;
//! * an error is only `BufferTooSmall`, writes nothing, and leaves the state as it was and the backend uncalled;
//! * the backend is called only with the application selected and the PIN state the key asks for;
//! * the security status, the reference data of the PIN and the PUK and their retry counters after every command
//!   are what SP 800-73-5 Part 2 §3.2.1 to §3.2.3 say: only the current PIN verifies or changes the PIN; a
//!   wrong value, verified before or not, costs exactly one retry of the reference it was for and ends the
//!   status of the PIN (not for a change of the PUK); a blocked PIN stays blocked until the current PUK
//!   unblocks it; a blocked PUK stays blocked; no other command moves any of these;
//! * which logical channels are open, and whether PIV is selected and the PIN verified on each, are after every
//!   command what SELECT, VERIFY and MANAGE CHANNEL make of them (ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.2), and
//!   MANAGE CHANNEL answers the status the model predicts;
//! * a response fetched with GET RESPONSE is the whole response of the operation that made it.

// Narrowing a generated number to an index or a byte is the point of a generator.
#![allow(clippy::cast_possible_truncation)]

use std::collections::VecDeque;

use apdu_core::Error;
use piv_applet::{KeyBackend, KeyError, PivApplet};
use piv_model::{AlgorithmId, DataObject, KeyRef, MechanismId, PIV_AID, PIV_AID_TRUNCATED};

const RETRIES: u8 = 4;
const PIN: [u8; 8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF];
/// The other PIN a change may set, `2222222`.
const OTHER_PIN: [u8; 8] = [0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0xFF];
const PUK: [u8; 8] = [0x00, 0xFF, 0x80, 0x7F, 0x41, 0x01, 0xFE, 0x10];
const OTHER_PUK: [u8; 8] = [0x5A; 8];
/// The channels the generator works on: both class byte forms, and their ends.
const CHANNELS: [u8; 5] = [0, 1, 3, 4, 19];

/// The channel of a class byte and the class it would have on the basic channel; `None` outside the two
/// interindustry ranges. ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3, written apart from the code under test.
fn split(cla: u8) -> Option<(u8, u8)> {
    match cla {
        0x00..=0x1F => Some((cla % 4, cla - cla % 4)),
        0x40..=0x7F => {
            let sm = if cla & 0x20 != 0 { 0x08 } else { 0 };
            Some((4 + cla % 16, (cla & 0x10) | sm))
        }
        _ => None,
    }
}

/// `command`, written for the basic channel, sent on `channel`. Secure messaging classes are left alone.
fn on_channel(mut command: Vec<u8>, channel: u8) -> Vec<u8> {
    if let Some(cla @ (0x00 | 0x10)) = command.first().copied() {
        command[0] = if channel < 4 {
            cla | channel
        } else {
            0x40 | cla | (channel - 4)
        };
    }
    command
}

/// One of the forms of MANAGE CHANNEL, on the basic channel's class byte.
fn manage(r: &mut Rng) -> Vec<u8> {
    let number = r.pick(&CHANNELS[1..]);
    match r.below(8) {
        0 | 1 => apdu(0, 0x70, 0, 0, &[], Some(1)),
        2 | 3 => apdu(0, 0x70, 0, number, &[], None),
        4 => apdu(0, 0x70, 0x80, 0, &[], None),
        5 | 6 => apdu(0, 0x70, 0x80, number, &[], None),
        // Ill formed: a reserved P1-P2, a wrong or missing Le, a chaining class.
        _ => apdu(
            r.pick(&[0x00, 0x10]),
            0x70,
            r.pick(&[0x00, 0x01, 0x80]),
            r.pick(&[0, 1, 20]),
            &[],
            (r.below(2) == 0).then(|| r.pick(&[0, 1, 2])),
        ),
    }
}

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

/// CHANGE REFERENCE DATA or RESET RETRY COUNTER, mostly with the current value and a well-formed new one.
fn change_reference(r: &mut Rng, pin: [u8; 8], puk: [u8; 8]) -> Vec<u8> {
    let (ins, p2, current) = match r.below(8) {
        0..=2 => (0x24, 0x80, pin),
        3 => (0x24, 0x81, puk),
        _ => (0x2C, 0x80, puk),
    };
    let mut current = current;
    // A blocked PUK stays so for the rest of a run, so a wrong one is the rarer.
    let of_the_puk = ins == 0x2C || p2 == 0x81;
    if r.below(if of_the_puk { 4 } else { 3 }) == 0 {
        current[r.below(6)] ^= 1;
    }
    let new = if p2 == 0x81 {
        [PUK, OTHER_PUK][r.below(2)]
    } else {
        [PIN, OTHER_PIN][r.below(2)]
    };
    apdu(0, ins, 0, p2, &[current, new].concat(), None)
}

fn generate_commands(r: &mut Rng, pin: [u8; 8], puk: [u8; 8]) -> Vec<Vec<u8>> {
    let one = match r.below(24) {
        20..=23 => change_reference(r, pin, puk),
        0 => {
            let aid: &[u8] = if r.below(4) == 0 {
                &PIV_AID_TRUNCATED
            } else {
                &PIV_AID
            };
            apdu(0, 0xA4, 0x04, 0, aid, Some(0))
        }
        1..=3 => apdu(0, 0x20, 0, 0x80, &pin, None),
        4 => {
            let mut wrong = pin;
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

/// The channels and security status as the test sees them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Model {
    open: [bool; 20],
    selected: [bool; 20],
    verified: [bool; 20],
    /// The channel on which the last thing that happened, chain links apart, was a successful VERIFY.
    fresh: Option<u8>,
    retries: u8,
    pin: [u8; 8],
    puk: [u8; 8],
    puk_retries: u8,
}

impl Model {
    const fn reset(&mut self) {
        self.open = [false; 20];
        self.open[0] = true;
        self.selected = [false; 20];
        self.verified = [false; 20];
        self.fresh = None;
    }

    fn close(&mut self, channel: usize) {
        (
            self.open[channel],
            self.selected[channel],
            self.verified[channel],
        ) = (false, false, false);
    }
}

/// What `command` on `channel` must leave of the PIN's status and the retry counter and, where VERIFY answers
/// it, the status word. SP 800-73-5 Part 2 §3.2.1 and §3.2.1.1; of the two words they allow a badly formed
/// PIN, the applet's `6A 80`, which changes nothing.
fn verify_rule(command: &[u8], channel: u8, model: Model) -> (bool, u8, Option<[u8; 2]>) {
    let ch = usize::from(channel);
    let unchanged = |sw| (model.verified[ch], model.retries, sw);
    let Ok((cmd, _)) = apdu_core::Command::parse(command) else {
        return unchanged(None);
    };
    if split(cmd.cla) != Some((channel, 0x00))
        || cmd.ins != 0x20
        || cmd.p2 != 0x80
        || !model.selected[ch]
    {
        return unchanged(None);
    }
    match cmd.p1 {
        0xFF if cmd.data.is_empty() => (false, model.retries, Some([0x90, 0x00])),
        0x00 if cmd.data.is_empty() => unchanged(Some(if model.verified[ch] {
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
            } else if cmd.data == model.pin {
                (true, RETRIES, Some([0x90, 0x00]))
            } else {
                let left = model.retries - 1;
                (false, left, Some([0x63, 0xC0 | left]))
            }
        }
        _ => unchanged(None),
    }
}

/// Whether `value` is a PIN as presented to the card. SP 800-73-5 Part 2 §2.4.3.
fn pin_form(value: &[u8]) -> bool {
    let digits = value.iter().take_while(|b| b.is_ascii_digit()).count();
    value.len() == 8 && digits >= 6 && value[digits..].iter().all(|&b| b == 0xFF)
}

/// Carries out CHANGE REFERENCE DATA and RESET RETRY COUNTER in the model and says what must be answered.
/// SP 800-73-5 Part 2 §3.2.2, §3.2.3; the words for what they leave open are the ROADMAP's.
fn reference_rule(command: &[u8], channel: u8, model: &mut Model) -> Option<[u8; 2]> {
    let ch = usize::from(channel);
    let (cmd, _) = apdu_core::Command::parse(command).ok()?;
    if split(cmd.cla) != Some((channel, 0x00))
        || !matches!(cmd.ins, 0x24 | 0x2C)
        || !model.selected[ch]
    {
        return None;
    }
    if cmd.p1 != 0 {
        return Some([0x6A, 0x86]);
    }
    let unblock = cmd.ins == 0x2C;
    let of_puk = !unblock && cmd.p2 == 0x81;
    if cmd.p2 != 0x80 && !of_puk {
        return Some([0x6A, 0x88]);
    }
    let left = if of_puk || unblock {
        model.puk_retries
    } else {
        model.retries
    };
    if left == 0 {
        return Some([0x69, 0x83]);
    }
    if cmd.data.len() != 16 {
        return Some([0x6A, 0x80]);
    }
    let (first, new) = cmd.data.split_at(8);
    if !of_puk && !pin_form(new) || !of_puk && !unblock && !pin_form(first) {
        return Some([0x6A, 0x80]);
    }
    let new: [u8; 8] = new.try_into().unwrap();
    let right = first
        == if of_puk || unblock {
            model.puk
        } else {
            model.pin
        };
    if !right {
        if !of_puk {
            model.verified[ch] = false;
        }
        let counter = if of_puk || unblock {
            &mut model.puk_retries
        } else {
            &mut model.retries
        };
        *counter -= 1;
        return Some([0x63, 0xC0 | *counter]);
    }
    if unblock {
        (model.pin, model.retries, model.puk_retries) = (new, RETRIES, RETRIES);
    } else if of_puk {
        (model.puk, model.puk_retries) = (new, RETRIES);
    } else {
        (model.pin, model.retries, model.verified[ch]) = (new, RETRIES, true);
    }
    Some([0x90, 0x00])
}

/// Carries out SELECT and MANAGE CHANNEL in the model and, for MANAGE CHANNEL, says what must be answered:
/// the response data and the status. ISO/IEC 7816-4:2005 §7.1.1, §7.1.2; the words for what the standard
/// leaves open are the ROADMAP's.
fn channel_rule(command: &[u8], sw: [u8; 2], model: &mut Model) -> Option<(Vec<u8>, [u8; 2])> {
    let (cmd, _) = apdu_core::Command::parse(command).ok()?;
    let split = split(cmd.cla);
    let done = Some((Vec::new(), [0x90, 0x00]));
    let refused = |a, b| Some((Vec::new(), [a, b]));
    if cmd.ins == 0xA4 {
        let piv = cmd.data == PIV_AID || cmd.data == PIV_AID_TRUNCATED;
        let selected = (cmd.p1, cmd.p2) == (0x04, 0x00) && piv && sw == [0x90, 0x00];
        if let Some((ch, 0x00)) = split.filter(|_| selected) {
            model.open[usize::from(ch)] = true;
            model.selected[usize::from(ch)] = true;
        }
        return None;
    }
    if cmd.ins != 0x70 {
        return None;
    }
    let Some((channel, base)) = split else {
        return refused(0x6E, 0x00);
    };
    let issuer = usize::from(channel);
    if base & 0x0C != 0 {
        return refused(0x68, 0x82);
    }
    if !model.open[issuer] {
        return refused(0x68, 0x81);
    }
    if base == 0x10 {
        return refused(0x68, 0x84);
    }
    let n = usize::from(cmd.p2);
    if !matches!(cmd.p1, 0x00 | 0x80) || n > 19 {
        return refused(0x6A, 0x86);
    }
    if !cmd.data.is_empty() {
        return refused(0x67, 0x00);
    }
    if (cmd.p1, n) == (0x00, 0) {
        match cmd.le {
            Some(1) => {}
            Some(_) => return refused(0x6C, 0x01),
            None => return refused(0x67, 0x00),
        }
    } else if cmd.le.is_some() {
        return refused(0x67, 0x00);
    }
    let open = |model: &mut Model, n: usize| {
        model.open[n] = true;
        model.selected[n] = issuer != 0 && model.selected[issuer];
    };
    match (cmd.p1, n) {
        (0x00, 0) => {
            let Some(free) = (1..20).find(|&n| !model.open[n]) else {
                return refused(0x6A, 0x81);
            };
            open(model, free);
            Some((vec![free as u8], [0x90, 0x00]))
        }
        (0x00, _) if model.open[n] => refused(0x6A, 0x86),
        (0x00, _) => {
            open(model, n);
            done
        }
        (_, 0) if issuer == 0 => refused(0x6A, 0x86),
        (_, 0) => {
            model.close(issuer);
            done
        }
        _ if issuer != 0 && issuer != n => refused(0x69, 0x85),
        _ if !model.open[n] => refused(0x62, 0x00),
        _ => {
            model.close(n);
            done
        }
    }
}

/// The applet's channels are the model's.
fn assert_channels(applet: &PivApplet<'_, Mock>, model: &Model, ctx: &str) {
    for n in 0..20u8 {
        let at = usize::from(n);
        assert_eq!(applet.is_channel_open(n), model.open[at], "{ctx}: open {n}");
        assert_eq!(
            applet.is_selected_on(n),
            model.selected[at],
            "{ctx}: selected {n}"
        );
        assert_eq!(
            applet.is_pin_verified_on(n),
            model.verified[at],
            "{ctx}: verified {n}"
        );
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
    opened: usize,
    closed: usize,
    keys_off_the_basic_channel: usize,
    pins_changed: usize,
    puks_changed: usize,
    unblocked: usize,
    unblocked_when_blocked: usize,
    puk_blocked: usize,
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
            .with_puk(&PUK, RETRIES)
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
            open: [false; 20],
            selected: [false; 20],
            verified: [false; 20],
            fresh: None,
            retries: RETRIES,
            pin: PIN,
            puk: PUK,
            puk_retries: RETRIES,
        };
        model.reset();
        let mut channel = 0;
        let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
        // The response being read out: what has arrived, and what it must come to.
        let mut reading: Option<(u8, Vec<u8>, Vec<u8>)> = None;
        // Most runs start where the deep paths are.
        if r.below(4) != 0 {
            queue.push_back(apdu(0, 0xA4, 0x04, 0, &PIV_AID, Some(0)));
            queue.push_back(apdu(0, 0x20, 0, 0x80, &PIN, None));
        }
        for step in 0..120 {
            if r.below(200) == 0 {
                applet.reset();
                model.reset();
                (channel, reading) = (0, None);
                assert_channels(&applet, &model, "after a reset");
            }
            if queue.is_empty() {
                // Now and then, move to another channel and, mostly, make it usable.
                if r.below(12) == 0 {
                    channel = r.pick(&CHANNELS);
                    if r.below(4) != 0 {
                        queue.push_back(on_channel(
                            apdu(0, 0xA4, 0x04, 0, &PIV_AID, Some(0)),
                            channel,
                        ));
                        let verify = apdu(0, 0x20, 0, 0x80, &model.pin, None);
                        queue.push_back(on_channel(verify, channel));
                    }
                }
                if r.below(8) == 0 {
                    let from = if r.below(3) == 0 { channel } else { 0 };
                    queue.push_back(on_channel(manage(&mut r), from));
                }
                queue.extend(
                    generate_commands(&mut r, model.pin, model.puk)
                        .into_iter()
                        .map(|c| on_channel(c, channel)),
                );
            }
            // Something else sometimes comes between the links of a chain.
            if queue.len() > 1 && r.below(10) == 0 {
                let other = if r.below(3) == 0 {
                    r.pick(&CHANNELS)
                } else {
                    channel
                };
                for c in generate_commands(&mut r, model.pin, model.puk)
                    .into_iter()
                    .rev()
                {
                    queue.push_front(on_channel(c, other));
                }
            }
            let mut command = queue.pop_front().unwrap();
            if r.below(12) == 0 {
                damage(&mut r, &mut command);
            }
            let size = if r.below(30) == 0 { r.below(258) } else { 258 };
            let mut out = vec![0xEE; size];
            let on = command.first().and_then(|&c| split(c)).map_or(0, |s| s.0);
            let on = if on < 20 { on } else { 0 };
            let at = usize::from(on);
            let calls = applet.backend().calls.len();
            let ctx = format!("seed {seed} step {step} {command:02X?}");

            let result = applet.process(&command, &mut out);

            let n = match result {
                Ok(n) => n,
                Err(e) => {
                    assert!(matches!(e, Error::BufferTooSmall { .. }), "{ctx}: {e:?}");
                    assert_channels(&applet, &model, &ctx);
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
                assert!(
                    model.selected[at],
                    "{ctx}: a key used with nothing selected"
                );
                reached.keys_off_the_basic_channel += usize::from(on != 0);
                let kind = match key.value() {
                    0x9E => 0,
                    0x9C => {
                        assert!(
                            model.verified[at] && model.fresh == Some(on),
                            "{ctx}: 9C without VERIFY"
                        );
                        1
                    }
                    0x9A => {
                        assert!(model.verified[at], "{ctx}: 9A without the PIN");
                        2
                    }
                    0x9D | 0x82..=0x95 => {
                        assert!(model.verified[at], "{ctx}: key management without the PIN");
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
            let (verified, retries, word) = verify_rule(&command, on, model);
            if let Some(word) = word {
                assert_eq!(sw, word, "{ctx}");
            }
            reached.wrong_while_verified +=
                usize::from(model.verified[at] && retries < model.retries);
            reached.blocked += usize::from(model.retries == 0);
            let presented = apdu_core::Command::parse(&command)
                .is_ok_and(|(c, _)| c.ins == 0x20 && c.data == model.pin);
            let link = command.first().and_then(|&c| split(c)) == Some((on, 0x10))
                && command.get(1) == Some(&0x87)
                && ok;
            model.fresh = (ok && presented || link && model.fresh == Some(on)).then_some(on);
            model.verified[at] = verified;
            model.retries = retries;
            // CHANGE REFERENCE DATA and RESET RETRY COUNTER, the only things that change reference data.
            let before = (model.pin, model.puk, model.retries);
            if let Some(word) = reference_rule(&command, on, &mut model) {
                assert_eq!(sw, word, "{ctx}");
                reached.pins_changed +=
                    usize::from(ok && command[1] == 0x24 && model.pin != before.0);
                reached.puks_changed += usize::from(model.puk != before.1);
                let unblock = ok && command[1] == 0x2C;
                reached.unblocked += usize::from(unblock);
                reached.unblocked_when_blocked += usize::from(unblock && before.2 == 0);
            }
            reached.puk_blocked += usize::from(model.puk_retries == 0);
            let digits = model.pin.iter().take_while(|b| b.is_ascii_digit()).count();
            assert_eq!(
                applet.pin_reference_data(),
                Some(&model.pin[..digits]),
                "{ctx}"
            );
            assert_eq!(applet.puk_reference_data(), Some(&model.puk), "{ctx}");
            assert_eq!(applet.puk_retries_left(), Some(model.puk_retries), "{ctx}");

            // SELECT and MANAGE CHANNEL, the only things that open, close and select.
            let before = model.open;
            if let Some((answer, status)) = channel_rule(&command, sw, &mut model) {
                assert_eq!((data, sw), (answer.as_slice(), status), "{ctx}");
            }
            reached.opened += (0..20).filter(|&n| !before[n] && model.open[n]).count();
            reached.closed += (0..20).filter(|&n| before[n] && !model.open[n]).count();
            assert_channels(&applet, &model, &ctx);
            assert_eq!(
                applet.pin_retries_left(),
                Some(model.retries),
                "{ctx}: retries"
            );

            // The response, whole or in parts.
            let get_response = command.get(1) == Some(&0xC0);
            if let Some(&_) = new.first() {
                reading = None;
                if ok || sw[0] == 0x61 {
                    let expected = tlv(0x7C, &tlv(0x82, &applet.backend().last));
                    reading = Some((on, Vec::new(), expected));
                }
            }
            if let Some((of, mut got, expected)) = reading.take() {
                // Any other command drops what was not fetched.
                if !new.is_empty() || get_response && (ok || sw[0] == 0x61) {
                    assert!(
                        !new.is_empty() || on == of,
                        "{ctx}: fetched on another channel"
                    );
                    got.extend_from_slice(data);
                    if ok {
                        assert_eq!(got, expected, "{ctx}");
                        reached.long_responses += usize::from(expected.len() > 256);
                    } else {
                        assert!(got.len() < expected.len(), "{ctx}");
                        assert!(expected.starts_with(&got), "{ctx}");
                        // Go on reading, most of the time.
                        if r.below(8) != 0 {
                            queue.push_front(on_channel(apdu(0, 0xC0, 0, 0, &[], Some(sw[1])), of));
                        }
                        reading = Some((of, got, expected));
                    }
                } else if get_response {
                    // Refused: what is pending stays.
                    reading = Some((of, got, expected));
                }
            }
        }
    }
    // Only worth its name if the deep paths are taken in quantity.
    assert!(
        reached.calls.iter().all(|&n| n > 300)
            && reached.long_responses > 300
            && reached.blocked > 200
            && reached.refused_unverified > 300
            && reached.too_small > 100
            && reached.wrong_while_verified > 100
            && reached.opened > 1000
            && reached.closed > 300
            && reached.keys_off_the_basic_channel > 300
            && reached.pins_changed > 300
            && reached.puks_changed > 100
            && reached.unblocked > 100
            && reached.unblocked_when_blocked > 5
            && reached.puk_blocked > 300,
        "calls {:?} long {} blocked {} unverified {} small {} wrong while verified {} \
         opened {} closed {} keys off channel 0 {} pins {} puks {} unblocked {} when blocked {} puk blocked {}",
        reached.calls,
        reached.long_responses,
        reached.blocked,
        reached.refused_unverified,
        reached.too_small,
        reached.wrong_while_verified,
        reached.opened,
        reached.closed,
        reached.keys_off_the_basic_channel,
        reached.pins_changed,
        reached.puks_changed,
        reached.unblocked,
        reached.unblocked_when_blocked,
        reached.puk_blocked
    );
}
