//! The host side of the workspace against `apdu_exchange::card_session::CardSession`: `ccid-usb`'s TPDU readers over
//! a mock USB device whose card is the session, T=0 and T=1, with and without PPS, and over a warm reset. The mock
//! reader sends a warm reset for `IccPowerOn` to an active slot (CCID 1.1 §6.1.1) and refuses to carry characters
//! at another speed than the card's, so a change of speed that one side misses fails the test.
//!
//! Every byte here is CONSTRUCTED: the descriptors, the ATRs, the APDUs and the card application, which answers
//! INS `10` with its command data reversed and INS `20` with `Le` bytes counting up.

mod common;

use std::collections::VecDeque;

use apdu_core::{Atr, AtrGroup, AtrSpec, Command, FiDi, MAX_ATR_LEN};
use apdu_exchange::card_session::{
    CardSession, CardSessionEvent, CardSessionStep, ResetKind, Speed, TX_LEN,
};
use apdu_exchange::t0::{Event, Step, T0Engine, Tpdu};
use apdu_exchange::t0_card::Transfer;
use apdu_exchange::t0_driver::T0Options;
use apdu_exchange::{Buffers, Policy, Transmit, exchange};
use ccid_usb::proto::{CommandBody, Limits, ProtocolParameters, ResponseBody};
use ccid_usb::{FiDiChoice, PpsOutcome, Reader, ReaderInfo, T0Reader, T1Reader, UsbBulk};

/// The mock reader with the card in its slot.
struct Device {
    card: CardSession,
    /// The Answer-to-Reset of each reset in turn; the last one is given again after that.
    atrs: VecDeque<Vec<u8>>,
    active: bool,
    /// What the card's and the reader's side of the contacts run at.
    card_speed: FiDi,
    reader_speed: FiDi,
    /// The protocol the last `SetParameters` named.
    protocol: u8,
    command: [u8; 512],
    response: Vec<u8>,
    queue: VecDeque<Vec<u8>>,
    /// Commands the application ran.
    processed: Vec<Vec<u8>>,
    resets: Vec<ResetKind>,
}

impl Device {
    fn new<const N: usize>(atrs: [Vec<u8>; N]) -> Self {
        Self {
            card: CardSession::new(),
            atrs: atrs.into(),
            active: false,
            card_speed: FiDi::DEFAULT,
            reader_speed: FiDi::DEFAULT,
            protocol: 0,
            command: [0; 512],
            response: Vec::new(),
            queue: VecDeque::new(),
            processed: Vec::new(),
            resets: Vec::new(),
        }
    }

    fn application(command: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = if command[1] == 0x10 {
            // CLA INS P1 P2 Lc data [Le]
            let n = usize::from(command[4]);
            command[5..5 + n].iter().rev().copied().collect()
        } else {
            let le = match command[4] {
                0 => 256,
                n => usize::from(n),
            };
            (0..le).map(|i| i.to_le_bytes()[0]).collect()
        };
        out.extend_from_slice(&[0x90, 0x00]);
        out
    }

    /// One event to the card and everything it leads to; the characters the card sends.
    fn card(&mut self, event: CardSessionEvent<'_>) -> Vec<u8> {
        let mut tx = [0; TX_LEN];
        let mut sent = Vec::new();
        let mut event = event;
        loop {
            let step = self
                .card
                .step(event, &self.response, &mut tx, &mut self.command)
                .unwrap();
            event = match step {
                CardSessionStep::Receive => return sent,
                CardSessionStep::Send { len, then, .. } => {
                    sent.extend_from_slice(&tx[..len]);
                    if let Some(speed) = then {
                        let Speed::Values(values) = speed else {
                            panic!("no implicit values here");
                        };
                        self.card_speed = values;
                    }
                    return sent;
                }
                CardSessionStep::Header(header) => CardSessionEvent::Transfer(match header[1] {
                    0x10 => Transfer::IncomingThenOutgoing,
                    _ => Transfer::Outgoing,
                }),
                CardSessionStep::Command { len } => {
                    self.processed.push(self.command[..len].to_vec());
                    self.response = Self::application(&self.command[..len]);
                    CardSessionEvent::Respond
                }
                other => panic!("the card says {other:?}"),
            };
        }
    }

    fn characters(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut sent = Vec::new();
        for &b in bytes {
            assert!(sent.is_empty(), "characters after the card's answer");
            sent = self.card(CardSessionEvent::Character(b));
        }
        sent
    }

    /// The reader's side of one T=0 command TPDU (CCID 1.1 §3.2.1).
    fn tpdu(&mut self, data: &[u8]) -> Vec<u8> {
        let [cla, ins, p1, p2] = data[..4].try_into().unwrap();
        let tpdu = if data.len() == 5 {
            let ne = if data[4] == 0 {
                256
            } else {
                u32::from(data[4])
            };
            Tpdu::outgoing(cla, ins, p1, p2, ne)
        } else {
            Tpdu::incoming(cla, ins, p1, p2, data.get(5..).unwrap_or_default())
        }
        .unwrap();
        let mut engine = T0Engine::new();
        let (mut tx, mut out) = ([0; 260], [0; 256]);
        let mut from_card = VecDeque::new();
        let mut step = engine.step(&tpdu, Event::Start, &mut tx, &mut out).unwrap();
        loop {
            match step {
                Step::Send { len } => {
                    for &b in &tx[..len] {
                        assert!(from_card.is_empty(), "the card spoke out of turn");
                        from_card.extend(self.card(CardSessionEvent::Character(b)));
                    }
                }
                Step::Receive => {}
                Step::Done { data_len, sw } => {
                    let mut reply = out[..data_len].to_vec();
                    reply.extend_from_slice(&[sw.sw1(), sw.sw2()]);
                    return reply;
                }
            }
            let byte = from_card.pop_front().expect("the card is silent");
            step = engine
                .step(&tpdu, Event::Character(byte), &mut tx, &mut out)
                .unwrap();
        }
    }

    fn xfr(&mut self, data: &[u8]) -> Vec<u8> {
        assert_eq!(
            self.reader_speed, self.card_speed,
            "the two sides of the line run at different speeds"
        );
        if self.card.protocol().is_none() && data[0] == 0xFF {
            self.characters(data)
        } else if self.protocol == 0 {
            self.tpdu(data)
        } else {
            self.characters(data)
        }
    }
}

impl UsbBulk for Device {
    type Error = common::MockError;

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        let message = ccid_usb::proto::Command::parse(data, &Limits::default()).unwrap();
        let (slot, seq) = (message.slot, message.seq);
        let reply = match message.body {
            CommandBody::IccPowerOn { .. } => {
                let kind = if self.active {
                    ResetKind::Warm
                } else {
                    ResetKind::Cold
                };
                self.active = true;
                self.resets.push(kind);
                let atr = if self.atrs.len() > 1 {
                    self.atrs.pop_front().unwrap()
                } else {
                    self.atrs[0].clone()
                };
                // CCID 1.1 §6.1.1: the parameters are the defaults again.
                self.reader_speed = FiDi::DEFAULT;
                self.card_speed = FiDi::DEFAULT;
                let parsed = Atr::parse(&atr).unwrap();
                self.protocol = parsed
                    .specific_mode()
                    .map_or(parsed.first_protocol(), |m| m.protocol);
                let sent = self.card(CardSessionEvent::Reset { kind, atr: &atr });
                common::data_block(slot, seq, 0, 0, 0, &sent)
            }
            CommandBody::IccPowerOff => {
                self.active = false;
                self.card.deactivate();
                common::slot_status(slot, seq, 1, 0, 0)
            }
            CommandBody::SetParameters(parameters) => {
                let (protocol, findex_dindex) = match &parameters {
                    ProtocolParameters::T0(p) => (0, p.findex_dindex),
                    ProtocolParameters::T1(p) => (1, p.findex_dindex),
                };
                self.protocol = protocol;
                self.reader_speed = FiDi::from_byte(findex_dindex).unwrap();
                let response = ccid_usb::proto::Response {
                    slot,
                    seq,
                    status: ccid_usb::proto::SlotStatus(0),
                    error: ccid_usb::proto::SlotError(0),
                    body: ResponseBody::Parameters {
                        protocol: Some(parameters),
                    },
                };
                let mut v = vec![0; 32];
                let n = response.encode_into(&mut v).unwrap();
                v.truncate(n);
                v
            }
            CommandBody::XfrBlock { data, .. } => {
                let piece = self.xfr(data);
                common::data_block(slot, seq, 0, 0, 0, &piece)
            }
            other => panic!("unexpected CCID command {other:?}"),
        };
        self.queue.push_back(reply);
        Ok(())
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let message = self.queue.pop_front().expect("nothing to read");
        buf[..message.len()].copy_from_slice(&message);
        Ok(message.len())
    }
}

/// TPDU level, neither automatic PPS bit, so the host makes the PPS exchange (CCID 1.1 §5.1). Constructed.
const TPDU_HOST_PPS: u32 = 0x0001_003E;

fn info() -> ReaderInfo {
    let blob = common::blob_features_max(TPDU_HOST_PPS, 271);
    ReaderInfo::from_tpdu_configuration(&blob).unwrap()
}

/// An ATR with `TA1` = `13` offering T=0 then T=1 when `first` is 0, T=1 alone when it is 1 (the types are in
/// ascending order, ISO/IEC 7816-3:2006 §8.2.3); `ta2` puts it in specific mode.
fn atr(first: u8, ta2: Option<u8>) -> Vec<u8> {
    let mut out = [0; MAX_ATR_LEN];
    let t1 = AtrGroup {
        t: 1,
        ta: Some(0xFE),
        tb: Some(0x45),
        tc: None,
    };
    let n = AtrSpec {
        ta1: Some(0x13),
        ta2,
        first_protocol: Some(first),
        groups: &[t1],
        ..AtrSpec::DEFAULT
    }
    .encode_into(&mut out)
    .unwrap();
    out[..n].to_vec()
}

/// A case 4 command with more data than T=1's block and a long response, and a case 2 command.
fn run_commands<T: Transmit>(t: &mut T)
where
    T::Error: core::fmt::Debug,
{
    let data: Vec<u8> = (0..=254u8).collect();
    let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 300]);
    for _ in 0..2 {
        let reply = exchange(
            t,
            &Command::new(0x00, 0x10, 0, 0).with_data(&data).with_le(256),
            &Policy::DEFAULT,
            Buffers {
                command: &mut tx,
                response: &mut rx,
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(reply.status.0, 0x9000);
        assert!(reply.data.iter().eq(data.iter().rev()));
    }
    let reply = exchange(
        t,
        &Command::new(0x00, 0x20, 0, 0).with_le(16),
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(reply.data, (0..16u8).collect::<Vec<_>>());
}

/// Powers the card on (a warm reset when it is on already), negotiates when `pps`, and runs the commands over
/// `protocol`. Returns the reader for another round.
fn round(mut reader: Reader<'_, Device>, protocol: u8, pps: bool) -> Reader<'_, Device> {
    let before = reader.usb().processed.len();
    let mut buf = [0; MAX_ATR_LEN];
    let atr = reader
        .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
        .unwrap();
    if pps {
        let outcome = reader
            .negotiate_pps(&atr, Some(protocol), FiDiChoice::Indicated)
            .unwrap();
        assert!(
            matches!(outcome, PpsOutcome::Negotiated { protocol: p, .. } if p == protocol),
            "{outcome:?}"
        );
    } else {
        reader
            .set_parameters_from_atr(&atr, FiDiChoice::Default)
            .unwrap();
    }
    let reader = if protocol == 0 {
        let mut t0 = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
        run_commands(&mut t0);
        t0.into_reader()
    } else {
        let params = apdu_core::t1::Params::from_atr(&atr).unwrap().unwrap();
        let mut t1 = T1Reader::new(reader, params).unwrap();
        run_commands(&mut t1);
        t1.into_reader()
    };
    let mut reader = reader;
    let device = reader.usb();
    assert_eq!(device.card.protocol(), Some(protocol));
    assert_eq!(device.processed.len() - before, 3, "each command ran once");
    let expected = if pps { 0x13 } else { 0x11 };
    assert_eq!(device.card_speed, FiDi::from_byte(expected).unwrap());
    assert_eq!(device.card.speed(), Speed::Values(device.card_speed));
    reader
}

#[test]
fn t0_and_t1_with_and_without_pps() {
    for protocol in [0, 1] {
        for pps in [false, true] {
            // Without PPS the protocol is the first offered one (ISO/IEC 7816-3:2006 §6.3.1).
            let first = if pps { 0 } else { protocol };
            let mut scratch = [0; 271];
            let device = Device::new([atr(first, None)]);
            let reader = Reader::new(device, info(), &mut scratch);
            round(reader, protocol, pps);
        }
    }
}

/// A warm reset starts over at `Fd`, `Dd` with no protocol, whatever the session before agreed, and may answer
/// with another Answer-to-Reset and end on another protocol.
#[test]
fn a_warm_reset_starts_a_new_session() {
    for protocol in [0, 1] {
        let mut scratch = [0; 271];
        let device = Device::new([atr(protocol, None), atr(0, None), atr(1 - protocol, None)]);
        let reader = Reader::new(device, info(), &mut scratch);
        let reader = round(reader, protocol, false);
        // The cold session ran without PPS; after the warm reset PPS agrees a faster speed.
        let reader = round(reader, protocol, true);
        // And back: nothing of the faster session is left.
        let mut reader = round(reader, 1 - protocol, false);
        assert_eq!(
            reader.usb().resets,
            [ResetKind::Cold, ResetKind::Warm, ResetKind::Warm]
        );
    }
}

/// A card that leaves specific mode out of its cold answer and names it in the warm one: no PPS, and the values of
/// `TA1` hold from the end of the Answer-to-Reset (ISO/IEC 7816-3:2006 §6.3.1).
#[test]
fn a_warm_reset_into_specific_mode_changes_speed_without_pps() {
    for protocol in [0u8, 1] {
        let mut scratch = [0; 271];
        let device = Device::new([atr(1 - protocol, None), atr(0, Some(0x80 | protocol))]);
        let reader = Reader::new(device, info(), &mut scratch);
        let mut reader = round(reader, 1 - protocol, false);
        let mut buf = [0; MAX_ATR_LEN];
        let atr = reader
            .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
            .unwrap();
        assert_eq!(
            reader.negotiate_pps(&atr, None, FiDiChoice::Indicated),
            Ok(PpsOutcome::NotNeeded)
        );
        reader
            .set_parameters_from_atr(&atr, FiDiChoice::Indicated)
            .unwrap();
        assert_eq!(reader.usb().card_speed, FiDi::from_byte(0x13).unwrap());
        if protocol == 0 {
            let mut t0 = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
            run_commands(&mut t0);
        } else {
            let params = apdu_core::t1::Params::from_atr(&atr).unwrap().unwrap();
            let mut t1 = T1Reader::new(reader, params).unwrap();
            run_commands(&mut t1);
        }
    }
}
