//! Deterministic pseudo-random hostile devices behind the TPDU and ICCD drivers (`fuzz.rs` covers the
//! methods of `Reader`). No new dependency.
//!
//! Not vectors. `T1Reader` talks to this crate's own `T1Card` behind a CCID mock that damages blocks, fails
//! transfers and puts in requests of its own; `T0Reader`, `IccdControl` and `negotiate_pps` talk to a device
//! that mostly follows the protocol and sometimes does not. Checked: no panic; a returned length fits the
//! caller's buffer; every call ends within a bound of transfers; with damage that the EDC catches, what
//! `T1Reader` delivers is what the card sent.

mod common;

use std::cell::Cell;
use std::rc::Rc;

use apdu_core::Atr;
use apdu_core::t1::{Edc, Params};
use apdu_exchange::Transmit;
use apdu_exchange::t0_driver::T0Options;
use apdu_exchange::t1_card::{CardEvent, CardStep, T1Card};
use ccid_usb::proto::{Command, CommandBody, Limits};
use ccid_usb::{
    Error, FiDiChoice, IccdControl, IccdControlInfo, PpsOutcome, Reader, ReaderInfo, T0Reader,
    T1Reader, UsbBulk, UsbClassControl, UsbClassInterrupt,
};
use common::{
    OFF_FEATURES, OFF_MAX_MESSAGE, assemble, blob, blob_features_max, blob_with_class,
    ccid_iccd_bulk, data_block, h, slot_status,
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
        usize::try_from((self.next() >> 16) % n as u64).unwrap()
    }
    fn byte(&mut self) -> u8 {
        self.next().to_be_bytes()[0]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// The most transfers one driver call may make before the test calls it unbounded.
const BOUND: usize = 6000;

/// TPDU level, automatic clock and baud, no automatic PPS or parameter negotiation.
const TPDU: u32 = 0x0001_0030;

fn tpdu_info() -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, 271)).unwrap()
}

/// The reply of the reader, waiting for the next Bulk-IN.
#[derive(Default)]
struct Pipe {
    reply: Vec<u8>,
    transfers: usize,
    /// Transfers allowed beyond [`BOUND`], for a device that is used for many calls.
    extra: usize,
    bulk_out: (u8, u8, u8),
}

impl Pipe {
    fn count(&mut self) {
        self.transfers += 1;
        assert!(
            self.transfers < BOUND + self.extra,
            "the driver does not end"
        );
    }

    /// Takes a command apart: its type, slot and bSeq are remembered; the block of an `XfrBlock` is returned.
    fn accept(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        self.count();
        let c = Command::parse(data, &Limits::default()).expect("the driver sends valid commands");
        self.bulk_out = (data[0], c.slot, c.seq);
        match c.body {
            CommandBody::XfrBlock { data, .. } => Some(data.to_vec()),
            CommandBody::SetParameters(_) => None,
            _ => {
                let (_, slot, seq) = self.bulk_out;
                self.reply = slot_status(slot, seq, 0, 0, 0);
                None
            }
        }
    }

    fn block(&mut self, block: &[u8]) {
        let (_, slot, seq) = self.bulk_out;
        self.reply = data_block(slot, seq, 0, 0, 0, block);
    }

    fn failed(&mut self, error: u8) {
        let (_, slot, seq) = self.bulk_out;
        self.reply = data_block(slot, seq, 0x40, error, 0, &[]);
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        self.count();
        let n = self.reply.len().min(buf.len());
        buf[..n].copy_from_slice(&self.reply[..n]);
        n
    }
}

// --- T=1 -------------------------------------------------------------------------------------

struct T1Device {
    rng: Rng,
    pipe: Pipe,
    card: T1Card,
    params: Params,
    response: Vec<u8>,
    /// The command the card last received whole.
    received: Vec<u8>,
    command: [u8; 700],
    /// Out of 100: how often a block is damaged or lost.
    noise: usize,
    /// Whether the device also lies, which voids the check of the response.
    lies: bool,
    lied: Rc<Cell<bool>>,
    /// Answer each command with [`answer_to`] it instead of `response`.
    echo: bool,
    /// An S(RESYNCH request) has arrived since this was last cleared.
    resync_asked: Rc<Cell<bool>>,
}

/// 100 bytes that tell one command from another, then `9000` (constructed).
fn answer_to(command: &[u8]) -> Vec<u8> {
    let mut answer: Vec<u8> = command.iter().map(|b| b ^ 0x5A).cycle().take(100).collect();
    answer.extend([0x90, 0x00]);
    answer
}

impl T1Device {
    fn turn(&mut self, block: &[u8]) {
        let mut tx = [0u8; 259];
        let mut block = block.to_vec();
        if block.get(1) == Some(&0xC0) {
            self.resync_asked.set(true);
            // the protocol starts over, so an earlier forged block no longer counts
            if self.echo {
                self.lied.set(false);
            }
        }
        if self.rng.below(100) < self.noise {
            match self.rng.below(4) {
                0 => return self.pipe.failed(0xFE),
                1 => return self.pipe.failed(0xFD),
                2 => block.truncate(self.rng.below(block.len())),
                _ => {
                    let at = self.rng.below(block.len());
                    block[at] ^= 1 << self.rng.below(8);
                }
            }
        }
        let mut step = self
            .card
            .step(
                CardEvent::Received(&block),
                &self.response,
                &mut tx,
                &mut self.command,
            )
            .expect("the card takes any block");
        if let CardStep::Command { len } = step {
            self.received = self.command[..len].to_vec();
            if self.echo {
                self.response = answer_to(&self.received);
            }
            let event = match self.rng.below(8) {
                0 => CardEvent::RequestWtx(self.rng.byte()),
                1 => CardEvent::RequestIfs(1 + u8::try_from(self.rng.below(254)).unwrap()),
                _ => CardEvent::Respond,
            };
            step = self
                .card
                .step(event, &self.response, &mut tx, &mut self.command)
                .unwrap();
        }
        // After S(WTX response), S(IFS response) or an abort the card answers on its own.
        if matches!(step, CardStep::Wait | CardStep::Aborted) {
            match self.card.step(
                CardEvent::Respond,
                &self.response,
                &mut tx,
                &mut self.command,
            ) {
                Ok(next) => step = next,
                Err(_) => return self.pipe.failed(0xFE),
            }
        }
        let CardStep::Send { len, .. } = step else {
            return self.pipe.failed(0xFE);
        };
        let mut reply = tx[..len].to_vec();
        if self.rng.below(100) < self.noise {
            match self.rng.below(3) {
                0 => return self.pipe.failed(0xFE),
                1 => reply.truncate(self.rng.below(reply.len())),
                _ => {
                    let at = self.rng.below(reply.len());
                    reply[at] ^= 1 << self.rng.below(8);
                }
            }
        }
        if self.lies && self.rng.below(12) == 0 {
            reply = self.lie();
        }
        self.pipe.block(&reply);
    }

    /// A block with a right EDC that the card did not send: any PCB, any information field.
    fn lie(&mut self) -> Vec<u8> {
        self.lied.set(true);
        let pcb = [
            0x00, 0x20, 0x40, 0x60, 0x80, 0x90, 0x81, 0x92, 0xC0, 0xC1, 0xC2, 0xC3, 0xE0, 0xE1,
            0xE2, 0xE3, 0x55,
        ][self.rng.below(17)];
        let n = match pcb {
            0x00..=0x60 => [0, 0, 1, 30, 254][self.rng.below(5)],
            0xC1 | 0xC3 | 0xE1 | 0xE3 => 1,
            _ => 0,
        };
        let mut block = vec![0, pcb, u8::try_from(n).unwrap()];
        block.extend(self.rng.bytes(n));
        match self.params.edc {
            Edc::Lrc => block.push(block.iter().fold(0, |a, b| a ^ b)),
            Edc::Crc => block.extend(apdu_core::t1::crc16(&block).to_le_bytes()),
        }
        block
    }
}

impl UsbBulk for T1Device {
    type Error = ();

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), ()> {
        if let Some(block) = self.pipe.accept(data) {
            self.turn(&block);
        }
        Ok(())
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        Ok(self.pipe.read(buf))
    }
}

#[test]
fn a_t1_reader_behind_a_noisy_or_lying_device_ends_and_delivers_no_wrong_bytes() {
    let (mut done, mut long, mut failed) = (0, 0, 0);
    for seed in 1..=900u64 {
        let mut r = Rng::seeded(seed);
        let params = Params {
            ifsc: [16, 32, 254][r.below(3)],
            edc: if r.below(2) == 0 { Edc::Lrc } else { Edc::Crc },
            ..Params::DEFAULT
        };
        let noise = [0, 3, 10, 30][r.below(4)];
        let lies = r.below(3) == 0;
        let device = T1Device {
            rng: Rng::seeded(seed ^ 0xABCD),
            pipe: Pipe::default(),
            card: T1Card::new(params).unwrap(),
            params,
            response: Vec::new(),
            received: Vec::new(),
            command: [0; 700],
            noise,
            lies,
            lied: Rc::default(),
            echo: false,
            resync_asked: Rc::default(),
        };
        let mut scratch = [0u8; 271];
        let reader = Reader::new(device, tpdu_info(), &mut scratch);
        let mut t1 = T1Reader::new(reader, params).unwrap();
        let mut reader_out = Vec::new();
        for exchange in 0..5 {
            let n = 1 + r.below(if params.ifsc < 32 { 60 } else { 500 });
            let command = r.bytes(n);
            let n = 2 + r.below(500);
            let answer = r.bytes(n);
            let mut out = vec![0xEE; [1, 40, 600, 600][r.below(4)]];
            // the reader is taken apart to reach the device between two exchanges
            let mut reader = t1.into_reader();
            let device = reader.usb();
            device.response.clone_from(&answer);
            device.pipe.transfers = 0;
            // A new T1Reader starts its numbers at 0, so the card does too.
            device.card = T1Card::new(params).unwrap();
            t1 = T1Reader::new(reader, params).unwrap();
            for round in 0..2 {
                reader_out.clear();
                if let Ok(n) = t1.transmit(&command, &mut out) {
                    assert!(n <= out.len(), "seed {seed}/{exchange}");
                    done += 1;
                    long += usize::from(n > 254);
                    reader_out.extend_from_slice(&out[..n]);
                } else {
                    failed += 1;
                }
                let mut reader = t1.into_reader();
                let device = reader.usb();
                if !device.lied.get() && !reader_out.is_empty() {
                    assert_eq!(reader_out, answer, "seed {seed}/{exchange}/{round}");
                    assert_eq!(device.received, command, "seed {seed}/{exchange}/{round}");
                }
                device.pipe.transfers = 0;
                device.card = T1Card::new(params).unwrap();
                t1 = T1Reader::new(reader, params).unwrap();
            }
        }
    }
    assert!(
        done > 2000 && long > 300 && failed > 1000,
        "{done} {long} {failed}"
    );
}

/// The same reader kept from one command to the next, so that its recovery by resynchronisation is run.
#[test]
fn a_t1_reader_that_is_kept_after_failures_still_ends() {
    // recovered: responses delivered after a resynchronisation; checked: those of them compared with the card's
    let (mut done, mut recovered, mut checked) = (0, 0, 0);
    for seed in 1..=900u64 {
        let mut r = Rng::seeded(seed);
        let device = T1Device {
            rng: Rng::seeded(seed ^ 0x1234),
            pipe: Pipe {
                extra: 60 * 100,
                ..Pipe::default()
            },
            card: T1Card::new(Params::DEFAULT).unwrap(),
            params: Params::DEFAULT,
            response: Vec::new(),
            received: Vec::new(),
            command: [0; 700],
            noise: [15, 25, 35][r.below(3)],
            lies: r.below(2) == 0,
            lied: Rc::default(),
            echo: true,
            resync_asked: Rc::default(),
        };
        let mut scratch = [0u8; 271];
        let asked = Rc::clone(&device.resync_asked);
        let lied = Rc::clone(&device.lied);
        let reader = Reader::new(device, tpdu_info(), &mut scratch);
        let mut t1 = T1Reader::new(reader, Params::DEFAULT).unwrap();
        for _ in 0..60 {
            let n = 1 + r.below(100);
            let command = r.bytes(n);
            let mut out = [0u8; 300];
            match t1.transmit(&command, &mut out) {
                Ok(n) => {
                    assert!(n <= out.len(), "seed {seed}");
                    done += 1;
                    let resynchronised = asked.replace(false);
                    recovered += usize::from(resynchronised);
                    // a block forged with a right EDC cannot be told from the card's
                    if !lied.get() {
                        assert_eq!(out[..n], answer_to(&command), "seed {seed}");
                        checked += usize::from(resynchronised);
                    }
                }
                Err(Error::WarmResetRequired) => {
                    // the reset: a new card and a new driver
                    let mut reader = t1.into_reader();
                    reader.usb().card = T1Card::new(Params::DEFAULT).unwrap();
                    lied.set(false);
                    t1 = T1Reader::new(reader, Params::DEFAULT).unwrap();
                }
                Err(_) => {}
            }
        }
    }
    assert!(
        done > 5000 && recovered > 5000 && checked > 4000,
        "{done} {recovered} {checked}"
    );
}

// --- T=0 -------------------------------------------------------------------------------------

struct T0Device {
    rng: Rng,
    pipe: Pipe,
}

impl UsbBulk for T0Device {
    type Error = ();

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), ()> {
        let Some(tpdu) = self.pipe.accept(data) else {
            return Ok(());
        };
        let r = &mut self.rng;
        if r.below(40) == 0 {
            self.pipe.failed([0xFE, 0xFD, 0x00][r.below(3)]);
            return Ok(());
        }
        // Data only where the TPDU asked for it, unless the card is lying.
        let asked = match tpdu.len() {
            5 if tpdu[1] != 0xD6 => usize::from(tpdu[4].wrapping_sub(1)) + 1,
            _ => 0,
        };
        let n = match r.below(8) {
            0 => r.below(260),
            1 => r.below(asked + 1),
            _ => asked,
        };
        let mut reply = r.bytes(n);
        let sw = match r.below(16) {
            0..=4 => [0x61, r.byte()],
            5 | 6 => [0x6C, r.byte()],
            7 => [r.byte(), r.byte()],
            8 => [0x6A, 0x82],
            _ => [0x90, 0x00],
        };
        reply.extend(sw);
        if r.below(30) == 0 {
            reply.truncate(r.below(reply.len()));
        }
        self.pipe.block(&reply);
        Ok(())
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        Ok(self.pipe.read(buf))
    }
}

#[test]
fn a_t0_reader_behind_a_hostile_card_ends_within_the_buffer() {
    let (mut done, mut long) = (0, 0);
    let mut envelope = vec![0u8; 2000];
    for seed in 1..=3000u64 {
        let mut r = Rng::seeded(seed);
        let device = T0Device {
            rng: Rng::seeded(seed ^ 0x5555),
            pipe: Pipe::default(),
        };
        let mut scratch = [0u8; 271];
        let reader = Reader::new(device, tpdu_info(), &mut scratch);
        let mut t0 = T0Reader::new(reader, T0Options::DEFAULT)
            .unwrap()
            .with_envelope_buffer(&mut envelope);
        for _ in 0..6 {
            // constructed: cases 1 to 4, short and longer than one TPDU, and damaged ones
            let n = [0, 0, 1, 20, 255, 256, 900][r.below(7)];
            let data = r.bytes(n);
            let le = [None, Some(1), Some(200), Some(256), Some(1000)][r.below(5)];
            let ins = if n == 0 { 0xB0 } else { 0xD6 };
            let mut command = apdu_core::Command::new(0, ins, r.byte(), r.byte()).with_data(&data);
            command.le = le;
            let mut bytes = vec![0u8; 1100];
            let form = command.natural_form().unwrap();
            let len = command.encode_into(form, &mut bytes).unwrap();
            bytes.truncate(len);
            if r.below(8) == 0 {
                let at = r.below(bytes.len());
                bytes[at] = r.byte();
            }
            let size = [0, 1, 2, 30, 258, 258, 3000][r.below(7)];
            let mut out = vec![0; size];
            let mut reader = t0.into_reader();
            reader.usb().pipe.transfers = 0;
            t0 = T0Reader::new(reader, T0Options::DEFAULT)
                .unwrap()
                .with_envelope_buffer(&mut envelope);
            if let Ok(n) = t0.transmit(&bytes, &mut out) {
                assert!((2..=size).contains(&n), "seed {seed}");
                done += 1;
                long += usize::from(n > 258);
            }
        }
    }
    assert!(done > 3000 && long > 100, "{done} {long}");
}

// --- PPS -------------------------------------------------------------------------------------

struct PpsDevice {
    rng: Rng,
    pipe: Pipe,
    parameters: Vec<u8>,
}

impl UsbBulk for PpsDevice {
    type Error = ();

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), ()> {
        if data[0] == 0x61 {
            self.pipe.count();
            self.parameters = data.to_vec();
            let (protocol, structure) = (data[7], data[10..].to_vec());
            let mut reply = vec![0x82, 0, 0, 0, 0, data[5], data[6], 0, 0, protocol];
            reply[1] = u8::try_from(structure.len()).unwrap();
            reply.extend(structure);
            if self.rng.below(5) == 0 {
                let at = self.rng.below(reply.len());
                reply[at] ^= 1 << self.rng.below(8);
            }
            self.pipe.reply = reply;
            return Ok(());
        }
        let Some(mut request) = self.pipe.accept(data) else {
            return Ok(());
        };
        let r = &mut self.rng;
        match r.below(10) {
            0 => {
                let at = r.below(request.len());
                request[at] ^= 1 << r.below(8);
            }
            1 => request.truncate(r.below(request.len())),
            2 => request.push(r.byte()),
            3 => {
                let n = r.below(9);
                request = r.bytes(n);
            }
            4 => {
                // constructed: PPS0 without PPS1, with a right PCK
                request = vec![0xFF, request[1] & 0x0F];
                request.push(0xFF ^ request[1]);
            }
            _ => {}
        }
        if r.below(20) == 0 {
            self.pipe.failed(0xFE);
        } else {
            self.pipe.block(&request);
        }
        Ok(())
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        Ok(self.pipe.read(buf))
    }
}

#[test]
fn pps_over_a_hostile_reply_ends_in_an_outcome_or_an_error() {
    let (mut negotiated, mut refused) = (0, 0);
    for seed in 1..=20_000u64 {
        let mut r = Rng::seeded(seed);
        // constructed: TS, T0, TA1, TD1 (T=0 or T=1), with TD2, TA3, TB3 and TCK for T=1
        let ta1 = [0x11, 0x13, 0x18, 0x94, 0x96, r.byte()][r.below(6)];
        let mut atr = if r.below(2) == 0 {
            vec![0x3B, 0x90, ta1, 0x00]
        } else {
            let mut a = vec![0x3B, 0x90, ta1, 0x81, 0x31, 0xFE, 0x45];
            a.push(a[1..].iter().fold(0, |x, y| x ^ y));
            a
        };
        if r.below(4) == 0 {
            let at = r.below(atr.len());
            atr[at] = r.byte();
        }
        let Ok(atr) = Atr::parse(&atr) else {
            continue;
        };
        let device = PpsDevice {
            rng: Rng::seeded(seed ^ 0x77),
            pipe: Pipe::default(),
            parameters: Vec::new(),
        };
        let mut scratch = [0u8; 271];
        let mut reader = Reader::new(device, tpdu_info(), &mut scratch);
        let protocol = [None, Some(0), Some(1), Some(r.byte())][r.below(4)];
        let choice = [FiDiChoice::Default, FiDiChoice::Indicated][r.below(2)];
        match reader.negotiate_pps(&atr, protocol, choice) {
            Ok(PpsOutcome::Negotiated { protocol, .. }) => {
                assert!(atr.protocols().contains(protocol), "seed {seed}");
                assert!(!reader.usb().parameters.is_empty(), "seed {seed}");
                negotiated += 1;
            }
            Ok(_) => {}
            Err(_) => refused += 1,
        }
    }
    assert!(
        negotiated > 1000 && refused > 1000,
        "{negotiated} {refused}"
    );
}

// --- ICCD control transfers ------------------------------------------------------------------

struct Control {
    rng: Rng,
    version_a: bool,
    transfers: usize,
}

impl Control {
    fn count(&mut self) {
        self.transfers += 1;
        assert!(self.transfers < BOUND, "the driver does not end");
    }
}

impl UsbClassControl for Control {
    type Error = ();

    fn class_out(&mut self, _: [u8; 8], _: &[u8]) -> Result<(), ()> {
        self.count();
        Ok(())
    }

    fn class_in(&mut self, setup: [u8; 8], buf: &mut [u8]) -> Result<usize, ()> {
        self.count();
        let r = &mut self.rng;
        if r.below(60) == 0 {
            return Ok(buf.len() + 1 + r.below(100));
        }
        for b in buf.iter_mut() {
            *b = r.byte();
        }
        let n = match r.below(8) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => buf.len(),
            _ => r.below(buf.len() + 1),
        };
        if let Some(first) = buf.first_mut() {
            *first = match (setup[1], self.version_a) {
                // GET_ICC_STATUS: a StatusByte
                (0xA0, _) => [0x00, 0x10, 0x11, 0x12, 0x13, 0x20, 0x40, 0x80, *first][r.below(9)],
                // DATA_BLOCK of version B: a bResponseType
                (0x6F, false) => {
                    [0x00, 0x00, 0x01, 0x02, 0x03, 0x10, 0x40, 0x80, *first][r.below(9)]
                }
                _ => *first,
            };
        }
        // GET_ICC_STATUS answers one byte
        Ok(if setup[1] == 0xA0 && r.below(10) != 0 {
            buf.len().min(1)
        } else if setup[1] == 0x6F && !self.version_a && buf.first() == Some(&0x80) {
            buf.len().min(3)
        } else if setup[1] == 0x6F && !self.version_a && buf.first() == Some(&0x10) {
            buf.len().min(1)
        } else {
            n
        })
    }

    fn wait_ms(&mut self, _: u32) {
        self.count();
    }
}

impl UsbClassInterrupt for Control {
    fn class_interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ()> {
        let r = &mut self.rng;
        for b in buf.iter_mut() {
            *b = r.byte();
        }
        if r.below(2) == 0 {
            buf[0] = 0x50 + u8::try_from(r.below(2)).unwrap();
        }
        Ok(match r.below(8) {
            0 => None,
            1 => Some(buf.len() + 1),
            2 => Some(r.below(buf.len() + 1)),
            _ => Some(r.below(5)),
        })
    }
}

fn control_blob(protocol: u8, features: u32, max: u32) -> Vec<u8> {
    let mut interface = h("09 04 01 00 00 0B 00 00 00");
    interface[7] = protocol;
    let mut class = ccid_iccd_bulk();
    class[OFF_FEATURES..OFF_FEATURES + 4].copy_from_slice(&features.to_le_bytes());
    class[OFF_MAX_MESSAGE..OFF_MAX_MESSAGE + 4].copy_from_slice(&max.to_le_bytes());
    assemble(&[&interface, &class])
}

#[test]
fn an_iccd_control_device_that_answers_anything_ends_within_the_buffer() {
    let mut done = [0usize; 2];
    let mut powered = 0;
    for seed in 1..=4000u64 {
        let mut r = Rng::seeded(seed);
        let protocol = 1 + u8::try_from(r.below(2)).unwrap();
        let features = [0x0002_0840, 0x0004_0840][r.below(2)];
        let max = [4, 261, 271, 65_554, u32::MAX][r.below(5)];
        let info = IccdControlInfo::from_configuration(&control_blob(protocol, features, max))
            .expect("a valid descriptor");
        let device = Control {
            rng: Rng::seeded(seed ^ 0x99),
            version_a: protocol == 1,
            transfers: 0,
        };
        let mut scratch = vec![0u8; [3, 64, 300, 70_000][r.below(4)]];
        let mut card = IccdControl::new(device, info, &mut scratch);
        card.set_max_polls(u32::try_from(r.below(5)).unwrap());
        for _ in 0..30 {
            card.usb().transfers = 0;
            let size = [0, 2, 33, 300, 1000][r.below(5)];
            let mut out = vec![0u8; size];
            let n = [0, 5, 261, 600][r.below(4)];
            let command = r.bytes(n);
            match r.below(6) {
                0 => {
                    if let Ok(n) = card.power_on(&mut out) {
                        assert!(n <= size, "seed {seed}");
                        powered += 1;
                    }
                }
                1 => drop(card.power_off()),
                2 => drop(card.slot_status()),
                3 => drop(card.poll_presence()),
                _ => {
                    if let Ok(n) = card.transmit(&command, &mut out) {
                        assert!(n <= size, "seed {seed}");
                        done[usize::from(protocol - 1)] += 1;
                    }
                }
            }
        }
    }
    assert!(
        done.iter().all(|&n| n > 500) && powered > 500,
        "{done:?} {powered}"
    );
}

// --- descriptors -----------------------------------------------------------------------------

#[test]
fn damaged_configurations_never_panic_the_setup_of_a_driver() {
    let valid = [
        blob(),
        blob_features_max(0x0002_0040, 271),
        blob_with_class(&ccid_iccd_bulk()),
        blob_features_max(TPDU, 271),
        blob_features_max(0x0004_0040, 65_554),
        assemble(&[&h("09 04 00 00 02 0B 00 00 00"), &ccid_iccd_bulk()]),
        control_blob(1, 0x0002_0840, 261),
        control_blob(2, 0x0004_0840, 271),
    ];
    let mut built = [0usize; 4];
    let mut r = Rng::seeded(42);
    let mut scratch = [0u8; 64];
    for round in 0..120_000 {
        let mut blob = valid[round % valid.len()].clone();
        for _ in 0..=r.below(3) {
            let at = r.below(blob.len());
            match r.below(6) {
                0 => blob[at] ^= 1 << r.below(8),
                1 => blob[at] = [0, 1, 2, 9, 54, 0xFF][r.below(6)],
                2 => blob.truncate(at.max(9)),
                3 => {
                    blob.remove(at);
                }
                4 => blob.insert(at, r.byte()),
                _ => blob[at] = r.byte(),
            }
        }
        // a dwMaxCCIDMessageLength at the edges, in the class descriptor wherever it now is
        if r.below(8) == 0 {
            let at = blob.windows(2).position(|w| w == [0x36, 0x21]);
            let field =
                at.and_then(|at| blob.get_mut(at + OFF_MAX_MESSAGE..at + OFF_MAX_MESSAGE + 4));
            if let Some(field) = field {
                let max: u32 = [0, 3, 4, 9, 10, 11, u32::MAX][r.below(7)];
                field.copy_from_slice(&max.to_le_bytes());
            }
        }
        // keep wTotalLength true most of the time, so the walk gets past the header
        if r.below(4) != 0 && blob.len() >= 4 {
            let total = u16::try_from(blob.len()).unwrap().to_le_bytes();
            blob[2..4].copy_from_slice(&total);
        }
        for (i, info) in [
            ReaderInfo::from_configuration(&blob),
            ReaderInfo::from_tpdu_configuration(&blob),
            ReaderInfo::from_configuration_lenient(&blob),
            ReaderInfo::from_iccd_bulk_configuration(&blob),
        ]
        .into_iter()
        .enumerate()
        {
            let Ok(info) = info else { continue };
            built[i] += 1;
            assert!(info.max_data_per_message() > 0);
            let _ = info.capabilities();
            let device = T0Device {
                rng: Rng::seeded(1),
                pipe: Pipe::default(),
            };
            let reader = Reader::new(device, info, &mut scratch);
            assert_eq!(
                reader.slot_states().slot_count(),
                u16::from(info.max_slot_index) + 1
            );
        }
        let _ = IccdControlInfo::from_configuration(&blob);
    }
    assert!(built.iter().all(|&n| n > 1000), "{built:?}");
}
