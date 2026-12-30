//! Deterministic pseudo-random replies against every `Reader` method. No new dependency: a
//! xorshift generator seeded per case. The device is hostile or broken, never honest: replies of
//! the wrong type, slot or bSeq, truncated, with a `dwLength` that disagrees with the transfer,
//! random status and error bytes, time extensions without end.
//!
//! Checked after every call: no panic; a returned length never exceeds the caller's buffer; every
//! Bulk-OUT message parses back (strict RFU) and is no larger than `dwMaxCCIDMessageLength`; the
//! busy-slot count equals the number of slots that report busy and never exceeds the bound the
//! descriptor gave.

mod common;

use apdu_core::Atr;
use apdu_exchange::Transmit;
use ccid_usb::proto::{
    ClockCommand, Command, Header, Limits, MechanicalFunction, PowerSelect, ProtocolParameters,
    T0ApduChanges,
};
use ccid_usb::{FiDiChoice, Reader, ReaderInfo, UsbBulk, UsbControl, UsbControlIn, UsbInterrupt};
use common::{OFF_FEATURES, OFF_MAX_MESSAGE, OFF_MAX_SLOT_INDEX, blob_with_class, class_with};

#[derive(Clone, Copy, Debug)]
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

struct Fuzz {
    rng: Rng,
    max_message: usize,
    last: Option<(u8, u8, u8)>,
    pending_extensions: usize,
    violations: Vec<String>,
}

fn response_type(command_type: u8) -> u8 {
    match command_type {
        0x62 | 0x6F | 0x69 => 0x80,
        0x61 | 0x6C | 0x6D => 0x82,
        0x6B => 0x83,
        0x73 => 0x84,
        _ => 0x81,
    }
}

impl Fuzz {
    fn reply(&mut self, cap: usize) -> Vec<u8> {
        let (ty, slot, seq) = self.last.unwrap_or((0x6F, 0, 0));
        let mut rt = response_type(ty);
        let mut slot = slot;
        let mut seq = seq;
        let mode = self.rng.below(12);
        let status = if self.pending_extensions > 0 {
            self.pending_extensions -= 1;
            0x80 | (self.rng.byte() & 0x03)
        } else {
            match self.rng.below(6) {
                0..=2 => self.rng.byte() & 0x03,
                3 => 0x40 | (self.rng.byte() & 0x03),
                4 => 0x80 | (self.rng.byte() & 0x03),
                _ => self.rng.byte(),
            }
        };
        if status & 0xC0 == 0x80 || self.rng.below(8) == 0 {
            self.pending_extensions = self.rng.below(3);
        }
        let error = self.rng.byte();
        if mode == 1 {
            slot = self.rng.byte() % 3;
        }
        if mode == 2 {
            seq = seq.wrapping_add(1 + self.rng.byte() % 3);
        }
        if mode == 3 {
            rt = [0x80, 0x81, 0x82, 0x83, 0x84][self.rng.below(5)];
        }
        let n = match self.rng.below(5) {
            0 => 0,
            1 => self.rng.below(16),
            2 => self.rng.below(cap.saturating_sub(10).max(1)),
            3 => self.rng.below(300),
            _ => 5 + 2 * self.rng.below(2),
        };
        let mut data: Vec<u8> = (0..n).map(|_| self.rng.byte()).collect();
        let byte9 = match self.rng.below(4) {
            0 => 0,
            1 => 1,
            2 => [0x10, 0x02, 0x03][self.rng.below(3)],
            _ => self.rng.byte(),
        };
        match rt {
            0x81 => data.clear(),
            0x84 => data.resize(8, 7),
            _ => {}
        }
        let mut dw = u32::try_from(data.len()).unwrap();
        let mut msg;
        match mode {
            4 => {
                // dwLength lies: larger, smaller, or huge
                dw = match self.rng.below(4) {
                    0 => dw + 1 + u32::try_from(self.rng.below(40)).unwrap(),
                    1 => dw.saturating_sub(1),
                    2 => u32::MAX - u32::try_from(self.rng.below(12)).unwrap(),
                    _ => 0x0001_0000,
                };
            }
            5 => {
                // pure random
                let len = self.rng.below(40);
                return (0..len).map(|_| self.rng.byte()).collect();
            }
            _ => {}
        }
        msg = Vec::new();
        msg.push(rt);
        msg.extend_from_slice(&dw.to_le_bytes());
        msg.extend_from_slice(&[slot, seq, status, error, byte9]);
        msg.extend_from_slice(&data);
        if mode == 6 {
            let cut = self.rng.below(msg.len() + 1);
            msg.truncate(cut);
        }
        if mode == 7 {
            for _ in 0..3 {
                msg.push(self.rng.byte());
            }
        }
        msg
    }
}

impl UsbBulk for Fuzz {
    type Error = u8;

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), u8> {
        // the fixed-size commands (SetParameters 15/17, SetDataRate 18 bytes) can exceed a
        // lenient descriptor's absurdly small limit; only the data-carrying ones are held to it
        if data.len() > self.max_message && matches!(data[0], 0x6F | 0x69 | 0x6B) {
            self.violations.push(format!(
                "sent {} bytes, dwMaxCCIDMessageLength is {}",
                data.len(),
                self.max_message
            ));
        }
        let limits = Limits {
            max_message_len: usize::MAX / 2,
            strict_rfu: true,
        };
        match Command::parse(data, &limits) {
            Ok(c) => {
                let h = Header::parse(data).unwrap();
                self.last = Some((h.message_type, c.slot, c.seq));
            }
            Err(e) => self
                .violations
                .push(format!("sent message does not parse: {e:?} {data:02X?}")),
        }
        if self.rng.below(40) == 0 {
            return Err(0xA1);
        }
        Ok(())
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, u8> {
        match self.rng.below(30) {
            0 => return Err(0xA2),
            1 => return Ok(0),
            2 => return Ok(buf.len() + 1 + self.rng.below(100)),
            _ => {}
        }
        let msg = self.reply(buf.len());
        if msg.len() > buf.len() {
            return Err(0xA3);
        }
        buf[..msg.len()].copy_from_slice(&msg);
        Ok(msg.len())
    }
}

impl UsbControl for Fuzz {
    fn control_out_no_data(&mut self, setup: [u8; 8]) -> Result<(), u8> {
        self.last = None;
        if setup[0] != 0x21 || setup[1] != 0x01 {
            self.violations
                .push(format!("bad abort setup {setup:02X?}"));
        }
        if self.rng.below(20) == 0 {
            return Err(0xA4);
        }
        Ok(())
    }
}

impl UsbControlIn for Fuzz {
    fn control_in(&mut self, _setup: [u8; 8], buf: &mut [u8]) -> Result<usize, u8> {
        match self.rng.below(5) {
            0 => Err(0xA5),
            1 => Ok(buf.len() + self.rng.below(9)),
            2 => Ok(self.rng.below(buf.len() + 1)),
            _ => {
                for b in buf.iter_mut() {
                    *b = self.rng.byte();
                }
                Ok(buf.len())
            }
        }
    }
}

impl UsbInterrupt for Fuzz {
    fn interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, u8> {
        match self.rng.below(6) {
            0 => return Ok(None),
            1 => return Err(0xA6),
            2 => return Ok(Some(buf.len() + 1)),
            _ => {}
        }
        let n = self.rng.below(buf.len() + 1);
        for b in &mut buf[..n] {
            *b = self.rng.byte();
        }
        if n > 0 && self.rng.below(2) == 0 {
            buf[0] = [0x50, 0x51][self.rng.below(2)];
        }
        Ok(Some(n))
    }
}

fn info(features: u32, max_message: u32, slots: u8, busy: u8) -> ReaderInfo {
    let mut class = class_with(OFF_MAX_SLOT_INDEX, &[slots - 1]);
    class[OFF_FEATURES..OFF_FEATURES + 4].copy_from_slice(&features.to_le_bytes());
    class[OFF_MAX_MESSAGE..OFF_MAX_MESSAGE + 4].copy_from_slice(&max_message.to_le_bytes());
    class[53] = busy;
    // bNumClockSupported, bNumDataRatesSupported
    class[18] = 3;
    class[27] = 2;
    ReaderInfo::from_configuration_lenient(&blob_with_class(&class)).unwrap()
}

// one flat list of the Reader methods, as a table of cases
#[allow(clippy::too_many_lines)]
#[test]
fn hostile_replies_never_panic_overrun_or_leak_a_busy_slot() {
    let atr_bytes = [0x3B, 0x00];
    let mut ops_run = 0usize;
    let mut okc = std::collections::BTreeMap::new();
    for seed in 1..=4000u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..4 {
            rng.next();
        }
        let features = [0x0002_0000u32, 0x0004_0000, 0x0002_0040, 0x0004_0100][rng.below(4)];
        let max_message = [271u32, 64, 21, 11, 4096, 65_554][rng.below(6)];
        let slots = u8::try_from(1 + rng.below(3)).unwrap();
        let busy = u8::try_from(rng.below(4)).unwrap();
        let info = info(features, max_message, slots, busy);
        let scratch_len = [16usize, 64, 300, 5000][rng.below(4)];
        let mut scratch = vec![0u8; scratch_len];
        let fuzz = Fuzz {
            rng,
            max_message: usize::try_from(max_message).unwrap(),
            last: None,
            pending_extensions: 0,
            violations: Vec::new(),
        };
        let mut r = Reader::new(fuzz, info, &mut scratch);
        r.set_max_time_extensions(1 + u32::try_from(seed % 4).unwrap());
        let atr = Atr::parse(&atr_bytes).unwrap();
        for step in 0..120 {
            let op = r.usb().rng.below(19);
            let out_len = r.usb().rng.below(400);
            let mut out = vec![0u8; out_len];
            let in_len = r.usb().rng.below(700);
            let input: Vec<u8> = (0..in_len)
                .map(|i| u8::try_from(i & 0xFF).unwrap())
                .collect();
            let new_slot = u8::try_from(r.usb().rng.below(4)).unwrap();
            let _ = r.set_slot(new_slot);
            let ctx = format!("seed {seed} step {step} op {op}");
            let cap = out.len();
            let got: Option<usize> = match op {
                0 => r.power_on(PowerSelect::Automatic, &mut out).ok(),
                1 => r
                    .power_on_atr(PowerSelect::Automatic, &mut out)
                    .ok()
                    .map(|_| 0),
                2 => r.transmit(&input, &mut out).ok(),
                3 => r.secure(&input, &mut out).ok(),
                4 => r.escape(&input[..input.len().min(40)], &mut out).ok(),
                5 => {
                    let slot = u8::try_from(r.usb().rng.below(4)).unwrap();
                    let cmd_len = r.usb().rng.below(300);
                    let _ = r.submit(slot, &input[..cmd_len.min(input.len())]);
                    None
                }
                6 | 7 => r.poll_response(&mut out).ok().map(|c| c.len),
                8 => {
                    let _ = r.abort();
                    None
                }
                9 => {
                    let _ = r.set_parameters_from_atr(&atr, FiDiChoice::Indicated);
                    None
                }
                10 => {
                    let _ = r.get_parameters();
                    let _ = r.reset_parameters();
                    None
                }
                11 => {
                    let mut l = [0u32; 8];
                    let k = r.usb().rng.below(9);
                    let a = r.clock_frequencies_khz(&mut l[..k]);
                    if let Ok(n) = a {
                        assert!(n <= 8, "{ctx}");
                    }
                    let _ = r.data_rates_bps(&mut l);
                    None
                }
                12 => {
                    let _ = r.poll_slots();
                    None
                }
                13 => {
                    let _ = r.mechanical(MechanicalFunction::LockCard);
                    let _ = r.icc_clock(ClockCommand::Restart);
                    let _ = r.power_off();
                    let _ = r.slot_status();
                    None
                }
                14 => {
                    let _ = r.t0_apdu(T0ApduChanges(3), 0, 0);
                    let _ = r.set_data_rate_and_clock_frequency(4000, 9600);
                    None
                }
                15 => {
                    let mut ibuf = [0u8; 40];
                    let _ = r.read_interrupt(&mut ibuf);
                    None
                }
                16 => {
                    let p = r.get_parameters();
                    if let Ok(Some(p)) = p {
                        let _ = r.set_parameters(p);
                    }
                    let _ =
                        r.set_parameters(ProtocolParameters::T0(ccid_usb::proto::T0Parameters {
                            findex_dindex: 0x11,
                            tcck_st0: 0,
                            guard_time: 0,
                            waiting_integer: 10,
                            clock_stop: ccid_usb::proto::ClockStop::NotAllowed,
                        }));
                    None
                }
                _ => r.transmit(&input[..input.len().min(5)], &mut out).ok(),
            };
            ops_run += 1;
            if got.is_some() {
                *okc.entry(op).or_insert(0usize) += 1;
            }
            if let Some(n) = got {
                assert!(n <= cap, "{ctx}: returned {n} for a {cap} byte buffer");
            }
            let counted = (0..=255u8).filter(|&s| r.is_busy(s)).count();
            assert_eq!(counted, r.busy_slots(), "{ctx}: busy count disagrees");
            assert!(
                r.busy_slots() <= usize::from(r.info().max_busy_slots.max(1)),
                "{ctx}: more commands queued than bMaxCCIDBusySlots"
            );
            let v = &r.usb().violations;
            assert!(v.is_empty(), "{ctx}: {v:?}");
        }
    }
    // the run must reach the success paths too, or it only tests the error returns
    for op in [0, 2, 3, 4, 6] {
        assert!(
            okc.get(&op).copied().unwrap_or(0) > 20,
            "op {op} rarely succeeds: {okc:?}"
        );
    }
    assert!(ops_run > 400_000);
}
