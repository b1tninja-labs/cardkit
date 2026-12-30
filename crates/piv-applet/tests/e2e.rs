//! Whole flows with the host side of the workspace and the applet connected in process.
//!
//! The host is `apdu-exchange` (directly over the applet, or over a `ccid-usb` reader whose USB device is the
//! [`Bench`] below); the card is `piv-applet`, behind `apdu_exchange::card_session::CardSession` where the reader
//! is at TPDU level: the session takes the reset, any PPS exchange and T=0 or T=1. No real reader, card or key is
//! involved.
//!
//! Every byte here is CONSTRUCTED: the PIN, the ATRs, the object values, the APDUs (from the command syntax of
//! SP 800-73-5 Part 2 §3.1 to §3.3), the CCID messages and descriptors, and the key results, which are the
//! arithmetic patterns of [`MockKeys`] and no cryptography. The `61`, `7C` and `AC` templates are read and
//! written by `piv-model`; [`the_templates_are_these_bytes_on_the_wire`] spells each out.

#[path = "../../ccid-usb/tests/common/mod.rs"]
mod ccid_common;

use std::collections::VecDeque;

use apdu_core::t1::{Edc, Params};
use apdu_core::{
    Atr, AtrGroup, AtrSpec, ChannelSupport, Command, FiDi, Historical, MAX_ATR_LEN, ManageChannel,
    StatedCapabilities,
};
use apdu_exchange::card_session::{
    CardSession, CardSessionEvent, CardSessionStep, ResetKind, Speed, TX_LEN,
};
use apdu_exchange::t0::{Event, Step, T0Engine, Tpdu};
use apdu_exchange::t0_card::Transfer;
use apdu_exchange::t0_driver::T0Options;
use apdu_exchange::{
    Buffers, Capabilities, LogicalChannels, Oversize, Policy, Transmit, exchange, exchange_tracked,
};
use ccid_usb::proto::ProtocolParameters;
use ccid_usb::{FiDiChoice, PpsOutcome, Reader, ReaderInfo, T0Reader, T1Reader, UsbBulk};
use piv_applet::{CHANNEL_CAPABILITY_BITS, KeyBackend, KeyError, PivApplet};
use piv_model::{
    AlgorithmId, ApplicationProperties, BuildError, ControlReference, DataObject,
    DynamicAuthentication, KeyRef, MechanismId, PIV_AID, PIV_RID,
};

// ---- the card ---------------------------------------------------------------------------------

/// CONSTRUCTED results, not cryptography: a signature is each input byte exclusive-or `5A` (RSA) or `30`,
/// `40`, ... (ECDSA), a shared secret is the X coordinate of the peer's point, reversed.
#[derive(Default)]
struct MockKeys {
    calls: Vec<(u8, u8, Vec<u8>)>,
}

impl KeyBackend for MockKeys {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }

    fn sign(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls
            .push((key.value(), algorithm.byte(), input.to_vec()));
        let signature = if algorithm.rsa_modulus_len().is_some() {
            rsa_result(input)
        } else {
            ecdsa_result(input)
        };
        out[..signature.len()].copy_from_slice(&signature);
        Ok(signature.len())
    }

    fn agree(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        peer: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls
            .push((key.value(), algorithm.byte(), peer.to_vec()));
        let secret = shared_secret(peer);
        out[..secret.len()].copy_from_slice(&secret);
        Ok(secret.len())
    }
}

fn rsa_result(input: &[u8]) -> Vec<u8> {
    input.iter().map(|b| b ^ 0x5A).collect()
}

fn ecdsa_result(hash: &[u8]) -> Vec<u8> {
    let mut v = vec![0x30, u8::try_from(hash.len()).unwrap()];
    v.extend_from_slice(hash);
    v
}

fn shared_secret(point: &[u8]) -> Vec<u8> {
    point[1..=(point.len() - 1) / 2]
        .iter()
        .rev()
        .copied()
        .collect()
}

const PIN: &[u8] = b"123456";
/// The length of the long object: the 1,856 bytes of the `apdu-exchange` reassembly test.
const CERT_LEN: usize = 1856;

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(seed))
        .collect()
}

struct Values {
    chuid: Vec<u8>,
    cert: Vec<u8>,
    fingerprints: Vec<u8>,
}

impl Values {
    fn new() -> Self {
        Self {
            chuid: pattern(12, 0xC0),
            cert: pattern(CERT_LEN, 1),
            fingerprints: pattern(700, 9),
        }
    }

    fn objects(&self) -> [(DataObject, &[u8]); 2] {
        [
            (DataObject::PivAuthCert, self.cert.as_slice()),
            (DataObject::Fingerprints, self.fingerprints.as_slice()),
        ]
    }
}

fn applet<'a>(
    values: &'a Values,
    objects: &'a [(DataObject, &'a [u8])],
) -> PivApplet<'a, MockKeys> {
    PivApplet::new()
        .with_chuid(&values.chuid)
        .unwrap()
        .with_objects(objects)
        .unwrap()
        .with_pin(PIN, 3)
        .unwrap()
        .with_backend(MockKeys::default())
}

/// The applet straight behind `Transmit`, recording each command; `fail_at` makes one transmission fail
/// before the card sees it.
struct Direct<'a> {
    applet: PivApplet<'a, MockKeys>,
    caps: Capabilities,
    sent: Vec<Vec<u8>>,
    fail_at: Option<usize>,
}

impl<'a> Direct<'a> {
    fn new(applet: PivApplet<'a, MockKeys>, caps: Capabilities) -> Self {
        Self {
            applet,
            caps,
            sent: Vec::new(),
            fail_at: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LineFailed;

impl Transmit for Direct<'_> {
    type Error = LineFailed;

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, LineFailed> {
        if self.fail_at == Some(self.sent.len()) {
            self.fail_at = None;
            return Err(LineFailed);
        }
        self.sent.push(command.to_vec());
        self.applet
            .process(command, response)
            .map_err(|_| LineFailed)
    }
}

// ---- the reader's side of USB -----------------------------------------------------------------

/// What is behind the reader's card contacts.
enum Contacts {
    /// An APDU level reader that carries each APDU to the card unchanged, as ISO/IEC 7816-3:2006 §12.3
    /// describes for T=1. `block` is the most data it puts in one `DataBlock` at extended level.
    Apdu {
        extended: bool,
        block: usize,
        command: Vec<u8>,
        rest: Vec<u8>,
    },
    /// A TPDU level reader: the card is a `CardSession`. Over T=1 the reader carries blocks; over T=0 the reader's
    /// side of each TPDU is `T0Engine` and they exchange one character at a time.
    Card(Box<CardLine>),
}

/// The card in a TPDU level slot.
struct CardLine {
    card: CardSession,
    /// The protocol the reader was last told (`SetParameters`).
    protocol: u8,
    /// Room for an extended command that comes by ENVELOPE.
    command: [u8; 1024],
    response: Vec<u8>,
    /// T=0: send a NULL byte before answering each command.
    null: bool,
    nulls: usize,
    /// T=0: the header of every TPDU the reader sent.
    tpdus: Vec<Vec<u8>>,
    /// T=1: ask for a waiting time extension before answering each command.
    wtx: bool,
    /// T=1: flip a bit of this block of the card (counted from 0) on its way to the host.
    noise: Option<usize>,
    blocks: usize,
    bwi_seen: Vec<u8>,
    /// What the card was told to change to.
    speed: Option<Speed>,
    /// The resets the card took.
    resets: Vec<ResetKind>,
}

impl CardLine {
    fn new() -> Self {
        Self {
            card: CardSession::new(),
            protocol: 0,
            command: [0; 1024],
            response: Vec::new(),
            null: false,
            nulls: 0,
            tpdus: Vec::new(),
            wtx: false,
            noise: None,
            blocks: 0,
            bwi_seen: Vec::new(),
            speed: None,
            resets: Vec::new(),
        }
    }

    /// A card that has had its cold reset with `atr`, for tests that drive it without a reader.
    fn powered(atr: &[u8]) -> Self {
        let mut line = Self::new();
        assert_eq!(line.reset(atr), atr);
        line
    }

    /// The reader's `IccPowerOn`: a warm reset when the card is powered already (CCID 1.1 §6.1.1).
    fn reset(&mut self, atr: &[u8]) -> Vec<u8> {
        let mut tx = [0; TX_LEN];
        let mut reset = |kind| {
            let event = CardSessionEvent::Reset { kind, atr };
            self.card.step(event, &[], &mut tx, &mut self.command)
        };
        let (kind, step) = match reset(ResetKind::Warm) {
            Ok(step) => (ResetKind::Warm, step),
            Err(_) => (ResetKind::Cold, reset(ResetKind::Cold).unwrap()),
        };
        self.resets.push(kind);
        let CardSessionStep::Send { len, .. } = step else {
            panic!("no Answer-to-Reset: {step:?}");
        };
        tx[..len].to_vec()
    }

    /// One character to the card; returns what the card sends for it, running the applet as asked.
    fn character(
        &mut self,
        byte: u8,
        applet: &mut PivApplet<'_, MockKeys>,
        processed: &mut Vec<Vec<u8>>,
    ) -> Vec<u8> {
        self.run(CardSessionEvent::Character(byte), applet, processed)
    }

    /// One event to the card and everything it leads to; returns what the card sends.
    fn run(
        &mut self,
        event: CardSessionEvent<'_>,
        applet: &mut PivApplet<'_, MockKeys>,
        processed: &mut Vec<Vec<u8>>,
    ) -> Vec<u8> {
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
                    self.speed = then.or(self.speed);
                    sent.extend_from_slice(&tx[..len]);
                    if self.card.protocol() != Some(0) || tx[..len] != [0x60] {
                        return sent;
                    }
                    self.nulls += 1;
                    CardSessionEvent::Respond
                }
                CardSessionStep::Header(header) => CardSessionEvent::Transfer(piv_transfer(header)),
                CardSessionStep::Command { len } => {
                    self.response = answer(applet, processed, &self.command[..len]);
                    if self.wtx {
                        CardSessionEvent::RequestWtx(3)
                    } else if self.null {
                        CardSessionEvent::Null
                    } else {
                        CardSessionEvent::Respond
                    }
                }
                other => panic!("the card says {other:?}"),
            };
        }
    }

    /// The reader's side of one command TPDU (CCID 1.1 §3.2.1): `CLA INS P1 P2` is case 1 and gets `P3 = 00`,
    /// five bytes fetch data, more send it. Returns the data and `SW1 SW2`.
    fn tpdu(
        &mut self,
        data: &[u8],
        applet: &mut PivApplet<'_, MockKeys>,
        processed: &mut Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let [cla, ins, p1, p2] = data[..4].try_into().unwrap();
        let tpdu = match data.len() {
            5 => {
                let ne = if data[4] == 0 {
                    256
                } else {
                    u32::from(data[4])
                };
                Tpdu::outgoing(cla, ins, p1, p2, ne)
            }
            _ => Tpdu::incoming(cla, ins, p1, p2, data.get(5..).unwrap_or_default()),
        }
        .unwrap();
        self.tpdus.push(tpdu.header().to_vec());
        let mut engine = T0Engine::new();
        let (mut tx, mut out) = ([0; 260], [0; 256]);
        let mut from_card = VecDeque::new();
        let mut step = engine.step(&tpdu, Event::Start, &mut tx, &mut out).unwrap();
        loop {
            match step {
                Step::Send { len } => {
                    for &b in &tx[..len] {
                        assert!(from_card.is_empty(), "the card spoke out of turn");
                        from_card.extend(self.character(b, applet, processed));
                    }
                }
                Step::Receive => {}
                Step::Done { data_len, sw } => {
                    assert!(from_card.is_empty(), "the card sent more than was read");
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
}

/// Which way the data of a command goes: the card's application knows it from the header (ISO/IEC 7816-3:2006
/// §10.3.1). VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER and PUT DATA return no data (SP 800-73-5
/// Part 2 §3.2, §3.3.1); MANAGE CHANNEL has no
/// command data, and returns data only with P1-P2 `0000` (ISO/IEC 7816-4:2005 §7.1.2).
fn piv_transfer([_, ins, p1, p2, _]: [u8; 5]) -> Transfer {
    match ins {
        0x70 if (p1, p2) == (0, 0) => Transfer::Outgoing,
        0x20 | 0x24 | 0x2C | 0xDB | 0x70 => Transfer::Incoming,
        _ => Transfer::IncomingThenOutgoing,
    }
}

/// The mock USB device of a CCID reader with the applet as its card.
struct Bench<'a> {
    applet: PivApplet<'a, MockKeys>,
    contacts: Contacts,
    atr: Vec<u8>,
    queue: VecDeque<Vec<u8>>,
    /// Command APDUs or TPDUs the applet processed.
    processed: Vec<Vec<u8>>,
}

impl<'a> Bench<'a> {
    fn new(applet: PivApplet<'a, MockKeys>, contacts: Contacts, atr: Vec<u8>) -> Self {
        Self {
            applet,
            contacts,
            atr,
            queue: VecDeque::new(),
            processed: Vec::new(),
        }
    }
}

fn answer(
    applet: &mut PivApplet<'_, MockKeys>,
    processed: &mut Vec<Vec<u8>>,
    command: &[u8],
) -> Vec<u8> {
    processed.push(command.to_vec());
    let mut out = [0; piv_applet::MAX_RESPONSE_LEN];
    let n = applet.process(command, &mut out).unwrap();
    out[..n].to_vec()
}

impl Bench<'_> {
    /// The answer to one `XfrBlock`: `bChainParameter` and `abData`.
    fn xfr(&mut self, bwi: u8, level: u16, data: &[u8]) -> (u8, Vec<u8>) {
        match &mut self.contacts {
            Contacts::Apdu {
                extended,
                block,
                command,
                rest,
            } => {
                // CCID 1.1 §6.1.4 (`wLevelParameter`) and §6.2.1 (`bChainParameter`).
                let continuing = level == 0x0010;
                if !continuing {
                    command.extend_from_slice(data);
                    if level == 0x0001 || level == 0x0003 {
                        return (0x10, Vec::new());
                    }
                    *rest = answer(&mut self.applet, &mut self.processed, command);
                    command.clear();
                }
                let n = if *extended {
                    rest.len().min(*block)
                } else {
                    rest.len()
                };
                let piece: Vec<u8> = rest.drain(..n).collect();
                let chain = match (continuing, rest.is_empty()) {
                    (false, true) => 0x00,
                    (false, false) => 0x01,
                    (true, true) => 0x02,
                    (true, false) => 0x03,
                };
                (chain, piece)
            }
            Contacts::Card(line) => {
                line.bwi_seen.push(bwi);
                let pps = line.card.protocol().is_none() && data[0] == 0xFF;
                if !pps && line.protocol == 0 {
                    return (0, line.tpdu(data, &mut self.applet, &mut self.processed));
                }
                let mut piece = Vec::new();
                for &b in data {
                    assert!(piece.is_empty(), "characters after the card's answer");
                    piece = line.character(b, &mut self.applet, &mut self.processed);
                }
                // The reply to S(WTX request): the answer was ready all along.
                if piece.is_empty() && line.wtx {
                    let respond = CardSessionEvent::Respond;
                    piece = line.run(respond, &mut self.applet, &mut self.processed);
                }
                if !pps {
                    if line.noise == Some(line.blocks) {
                        *piece.last_mut().unwrap() ^= 0x01;
                    }
                    line.blocks += 1;
                }
                (0, piece)
            }
        }
    }
}

impl UsbBulk for Bench<'_> {
    type Error = ccid_common::MockError;

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        use ccid_usb::proto::{CommandBody, Limits, ResponseBody};

        let message = ccid_usb::proto::Command::parse(data, &Limits::default()).unwrap();
        let (slot, seq) = (message.slot, message.seq);
        let reply = match message.body {
            CommandBody::IccPowerOn { .. } => {
                let atr = match &mut self.contacts {
                    // The application is reset with the card, as `CardSession` asks of its caller.
                    Contacts::Card(line) => {
                        self.applet.reset();
                        line.reset(&self.atr)
                    }
                    Contacts::Apdu { .. } => self.atr.clone(),
                };
                ccid_common::data_block(slot, seq, 0, 0, 0, &atr)
            }
            CommandBody::IccPowerOff => ccid_common::slot_status(slot, seq, 1, 0, 0),
            CommandBody::SetParameters(parameters) => {
                if let Contacts::Card(line) = &mut self.contacts {
                    line.protocol = match parameters {
                        ProtocolParameters::T0(_) => 0,
                        ProtocolParameters::T1(_) => 1,
                    };
                }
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
            CommandBody::XfrBlock {
                bwi,
                level_parameter,
                data,
            } => {
                let (chain, piece) = self.xfr(bwi, level_parameter, data);
                ccid_common::data_block(slot, seq, 0, 0, chain, &piece)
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

/// `dwFeatures` of the three exchange levels used here (CCID 1.1 §5.1), constructed.
const SHORT: u32 = 0x0002_00BE;
const EXTENDED: u32 = 0x0004_00BE;
const TPDU: u32 = 0x0001_00BE;
/// TPDU level with neither automatic PPS bit (`00000040`, `00000080`): the host makes the PPS exchange.
const TPDU_HOST_PPS: u32 = 0x0001_003E;

fn info(features: u32) -> ReaderInfo {
    let blob = ccid_common::blob_features_max(features, 271);
    if features == TPDU || features == TPDU_HOST_PPS {
        ReaderInfo::from_tpdu_configuration(&blob).unwrap()
    } else {
        ReaderInfo::from_configuration(&blob).unwrap()
    }
}

/// The bytes of `spec`, written by the card side's writer.
fn encode(spec: &AtrSpec<'_>) -> Vec<u8> {
    let mut atr = [0; MAX_ATR_LEN];
    let n = spec.encode_into(&mut atr).unwrap();
    atr[..n].to_vec()
}

/// A CONSTRUCTED T=1 ATR with no `TA3`: IFSC 32.
fn atr_t1_ifsc_32() -> Vec<u8> {
    encode(&AtrSpec {
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    })
}

/// The specific bytes of T=1: `TA3` `FE` (IFSC 254), `TB3` `45`, and with `crc` a `TC3` `01`.
fn t1_group(crc: bool) -> AtrGroup {
    AtrGroup {
        t: 1,
        ta: Some(0xFE),
        tb: Some(0x45),
        tc: crc.then_some(0x01),
    }
}

/// A CONSTRUCTED T=1 ATR with the bytes of [`t1_group`].
fn atr_t1_ifsc_254(crc: bool) -> Vec<u8> {
    encode(&AtrSpec {
        first_protocol: Some(1),
        groups: &[t1_group(crc)],
        ..AtrSpec::DEFAULT
    })
}

/// A CONSTRUCTED T=0 ATR.
fn atr_t0() -> Vec<u8> {
    encode(&AtrSpec::DEFAULT)
}

/// `atr` offering what `apdu_core::AtrSpec` of `spec` offers, with historical bytes that state the applet's
/// logical channels: category `80`, then the capabilities object `73` (ISO/IEC 7816-4:2005 §8.1.1, Table 88).
/// CONSTRUCTED: the other two table bytes are zero, the third states chaining and the channels.
fn with_channel_capabilities(spec: AtrSpec<'_>) -> Vec<u8> {
    let historical = [0x80, 0x73, 0x00, 0x00, 0x80 | CHANNEL_CAPABILITY_BITS];
    let mut atr = [0; MAX_ATR_LEN];
    let spec = AtrSpec {
        historical: &historical,
        ..spec
    };
    let n = spec.encode_into(&mut atr).unwrap();
    atr[..n].to_vec()
}

/// The ATRs of these flows, byte for byte (CONSTRUCTED, worked by hand).
#[test]
fn the_atrs_of_the_flows_are_the_bytes_worked_by_hand() {
    assert_eq!(atr_t0(), [0x3B, 0x00]);
    assert_eq!(atr_t1_ifsc_32(), [0x3B, 0x80, 0x01, 0x81]);
    assert_eq!(
        atr_t1_ifsc_254(false),
        [0x3B, 0x80, 0x81, 0x31, 0xFE, 0x45, 0x8B]
    );
    assert_eq!(
        atr_t1_ifsc_254(true),
        [0x3B, 0x80, 0x81, 0x71, 0xFE, 0x45, 0x01, 0xCA]
    );
}

// ---- the host ---------------------------------------------------------------------------------

fn send_with<T: Transmit>(t: &mut T, command: &Command<'_>, policy: &Policy) -> (Vec<u8>, u16)
where
    T::Error: core::fmt::Debug,
{
    // A command of 394 bytes (the longest here) may go out whole on an extended transport.
    // A T=0 reader follows `61xx` itself, so the response buffer holds the whole of the longest object.
    let (mut tx, mut rx, mut out) = ([0; 1024], [0; 4096], [0; 4096]);
    let buffers = Buffers {
        command: &mut tx,
        response: &mut rx,
    };
    let r = exchange(t, command, policy, buffers, &mut out).unwrap();
    (r.data.to_vec(), r.status.0)
}

fn send<T: Transmit>(t: &mut T, command: &Command<'_>) -> (Vec<u8>, u16)
where
    T::Error: core::fmt::Debug,
{
    send_with(t, command, &Policy::DEFAULT)
}

/// Sends a PIV command and checks that its status is in the response table `piv-model` has for it.
fn piv<T: Transmit>(t: &mut T, command: &Command<'_>, which: piv_model::Command) -> (Vec<u8>, u16)
where
    T::Error: core::fmt::Debug,
{
    let (data, sw) = send(t, command);
    assert!(
        which.allows(piv_model::StatusWord(sw)),
        "{which:?} answered {sw:04X}, which its table does not list"
    );
    (data, sw)
}

fn select() -> Command<'static> {
    Command::new(0x00, 0xA4, 0x04, 0x00)
        .with_data(&PIV_AID)
        .with_le(256)
}

fn get_data(tag_list: &[u8]) -> Command<'_> {
    Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(tag_list)
        .with_le(256)
}

fn tag_list(object: DataObject) -> Vec<u8> {
    let tag = object.tag();
    let mut list = vec![0x5C, u8::try_from(tag.as_bytes().len()).unwrap()];
    list.extend_from_slice(tag.as_bytes());
    list
}

fn padded(pin: &[u8]) -> [u8; 8] {
    let mut p = [0xFF; 8];
    p[..pin.len()].copy_from_slice(pin);
    p
}

fn verify(data: &[u8]) -> Command<'_> {
    Command::new(0x00, 0x20, 0x00, 0x80).with_data(data)
}

fn ber(tag: u8, value: &[u8]) -> Vec<u8> {
    let [.., high, low] = value.len().to_be_bytes();
    let mut v = match value.len() {
        0..=0x7F => vec![tag, low],
        0x80..=0xFF => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    v.extend_from_slice(value);
    v
}

/// The data a builder of `piv-model` writes.
fn built(write: impl Fn(&mut [u8]) -> Result<usize, BuildError>) -> Vec<u8> {
    let mut out = [0; 1024];
    let len = write(&mut out).unwrap();
    out[..len].to_vec()
}

/// A request for the response to a challenge, `7C { 82 00, 81 challenge }`.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
fn challenge(value: &[u8]) -> Vec<u8> {
    let request = DynamicAuthentication {
        response: Some(&[]),
        challenge: Some(value),
        ..DynamicAuthentication::default()
    };
    built(|o| request.write(o))
}

/// A request for a shared secret, `7C { 82 00, 85 point }`.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
fn exponentiation(point: &[u8]) -> Vec<u8> {
    let request = DynamicAuthentication {
        response: Some(&[]),
        exponentiation: Some(point),
        ..DynamicAuthentication::default()
    };
    built(|o| request.write(o))
}

fn authenticate(algorithm: u8, key: u8, data: &[u8]) -> Command<'_> {
    Command::new(0x00, 0x87, algorithm, key)
        .with_data(data)
        .with_le(256)
}

/// The value of `82` in the `7C` of a GENERAL AUTHENTICATE response, which holds nothing else.
fn response_value(data: &[u8]) -> Vec<u8> {
    let read = DynamicAuthentication::parse(data).unwrap();
    let only = DynamicAuthentication {
        response: read.response,
        ..DynamicAuthentication::default()
    };
    assert_eq!(read, only);
    read.response.unwrap().to_vec()
}

fn point(len: usize) -> Vec<u8> {
    let mut p = pattern(len, 0x33);
    p[0] = 0x04;
    p
}

const RSA_2048: u8 = 0x07;
const RSA_3072: u8 = 0x05;
const ECC_P256: u8 = 0x11;
const ECC_P384: u8 = 0x14;

/// The flow of a PIV host: select, read, verify, read long objects, sign, key transport, key agreement.
fn whole_flow<T: Transmit>(t: &mut T, values: &Values)
where
    T::Error: core::fmt::Debug,
{
    use piv_model::Command as C;

    let (apt, sw) = piv(t, &select(), C::Select);
    assert_eq!(sw, 0x9000);
    let apt = ApplicationProperties::parse(&apt).unwrap();
    assert_eq!((apt.aid, apt.authority_aid), (&PIV_AID[..], &PIV_RID[..]));

    let (chuid, sw) = piv(t, &get_data(&tag_list(DataObject::Chuid)), C::GetData);
    assert_eq!(sw, 0x9000);
    assert_eq!(chuid, ber(0x53, &values.chuid));

    let fingerprints = tag_list(DataObject::Fingerprints);
    assert_eq!(piv(t, &get_data(&fingerprints), C::GetData).1, 0x6982);

    let wrong = padded(b"999999");
    assert_eq!(piv(t, &verify(&wrong), C::Verify).1, 0x63C2);
    let right = padded(PIN);
    assert_eq!(piv(t, &verify(&right), C::Verify).1, 0x9000);

    let cert = tag_list(DataObject::PivAuthCert);
    let (data, sw) = piv(t, &get_data(&cert), C::GetData);
    assert_eq!(sw, 0x9000);
    assert_eq!(data, ber(0x53, &values.cert));
    let (data, sw) = piv(t, &get_data(&fingerprints), C::GetData);
    assert_eq!(sw, 0x9000);
    assert_eq!(data, ber(0x53, &values.fingerprints));

    // Signature with 9A, RSA 2048 and 3072: the command needs two links, the response GET RESPONSE.
    for (algorithm, key, modulus) in [(RSA_2048, 0x9A, 256), (RSA_3072, 0x9A, 384)] {
        let block = pattern(modulus, 0x11);
        let data = challenge(&block);
        let (answer, sw) = piv(
            t,
            &authenticate(algorithm, key, &data),
            C::GeneralAuthenticate,
        );
        assert_eq!(sw, 0x9000);
        assert_eq!(response_value(&answer), rsa_result(&block));
    }

    // RSA key transport with the key management key.
    let block = pattern(256, 0x77);
    let data = challenge(&block);
    let (answer, sw) = piv(
        t,
        &authenticate(RSA_2048, 0x9D, &data),
        C::GeneralAuthenticate,
    );
    assert_eq!(sw, 0x9000);
    assert_eq!(response_value(&answer), rsa_result(&block));

    // 9C needs a VERIFY immediately before it: for RSA the links of the chain stand between the two.
    assert_eq!(piv(t, &verify(&right), C::Verify).1, 0x9000);
    let block = pattern(256, 0x2C);
    let data = challenge(&block);
    let (answer, sw) = piv(
        t,
        &authenticate(RSA_2048, 0x9C, &data),
        C::GeneralAuthenticate,
    );
    assert_eq!(sw, 0x9000);
    assert_eq!(response_value(&answer), rsa_result(&block));

    let hash = pattern(48, 0x55);
    let data = challenge(&hash);
    let sign = authenticate(ECC_P384, 0x9C, &data);
    assert_eq!(piv(t, &sign, C::GeneralAuthenticate).1, 0x6982);
    assert_eq!(piv(t, &verify(&right), C::Verify).1, 0x9000);
    let (answer, sw) = piv(t, &sign, C::GeneralAuthenticate);
    assert_eq!(sw, 0x9000);
    assert_eq!(response_value(&answer), ecdsa_result(&hash));

    for (algorithm, len) in [(ECC_P256, 65), (ECC_P384, 97)] {
        let peer = point(len);
        let data = exponentiation(&peer);
        let (answer, sw) = piv(
            t,
            &authenticate(algorithm, 0x9D, &data),
            C::GeneralAuthenticate,
        );
        assert_eq!(sw, 0x9000);
        assert_eq!(response_value(&answer), shared_secret(&peer));
    }

    // GENERATE: this flow authenticates no administrator (tests/put_data.rs does).
    let request = ControlReference {
        mechanism: MechanismId::EccP256,
        parameter: None,
    };
    let data = built(|o| request.write(o));
    let generate = Command::new(0x00, 0x47, 0x00, 0x9A)
        .with_data(&data)
        .with_le(256);
    assert_eq!(piv(t, &generate, C::GenerateKeyPair).1, 0x6982);
}

/// The builders and parsers of `piv-model` and the applet could agree on a shared mistake, so each template is
/// spelt out here once. CONSTRUCTED. The applet refuses GENERATE before it reads the `AC` template (no
/// administrator is authenticated here), so that one is only compared; the `7F49` answer is in the applet's unit tests.
#[test]
fn the_templates_are_these_bytes_on_the_wire() {
    let values = Values::new();
    let objects = values.objects();
    let mut card = Direct::new(applet(&values, &objects), Capabilities::SHORT_APDU);

    let mut apt = vec![0x61, 0x16, 0x4F, 0x0B];
    apt.extend_from_slice(&PIV_AID);
    apt.extend_from_slice(&[0x79, 0x07, 0x4F, 0x05]);
    apt.extend_from_slice(&PIV_RID);
    assert_eq!(send(&mut card, &select()), (apt, 0x9000));

    let request = [0x7C, 0x06, 0x82, 0x00, 0x81, 0x02, 0xAB, 0xCD];
    assert_eq!(challenge(&[0xAB, 0xCD]), request);
    let request = [0x7C, 0x05, 0x82, 0x00, 0x85, 0x01, 0x04];
    assert_eq!(exponentiation(&[0x04]), request);

    let hash = [0x5A; 32];
    let mut request = vec![0x7C, 0x24, 0x82, 0x00, 0x81, 0x20];
    request.extend_from_slice(&hash);
    assert_eq!(send(&mut card, &verify(&padded(PIN))).1, 0x9000);
    let (answer, sw) = send(&mut card, &authenticate(ECC_P256, 0x9A, &request));
    let mut expected = vec![0x7C, 0x24, 0x82, 0x22, 0x30, 0x20];
    expected.extend_from_slice(&hash);
    assert_eq!((&answer, sw), (&expected, 0x9000));
    assert_eq!(response_value(&answer), expected[4..]);

    let generate = ControlReference {
        mechanism: MechanismId::EccP256,
        parameter: None,
    };
    assert_eq!(built(|o| generate.write(o)), [0xAC, 0x03, 0x80, 0x01, 0x11]);
}

/// The key, algorithm and input length of every operation of [`whole_flow`], in order.
fn assert_every_operation_reached_the_keys(applet: &PivApplet<'_, MockKeys>) {
    let calls: Vec<(u8, u8, usize)> = applet
        .backend()
        .calls
        .iter()
        .map(|(k, a, input)| (*k, *a, input.len()))
        .collect();
    assert_eq!(
        calls,
        [
            (0x9A, RSA_2048, 256),
            (0x9A, RSA_3072, 384),
            (0x9D, RSA_2048, 256),
            (0x9C, RSA_2048, 256),
            (0x9C, ECC_P384, 48),
            (0x9D, ECC_P256, 65),
            (0x9D, ECC_P384, 97),
        ]
    );
}

/// How many commands were links of a chain but the last (CLA `10`).
fn chain_links(processed: &[Vec<u8>]) -> usize {
    processed.iter().filter(|c| c[0] == 0x10).count()
}

/// How many commands were GET RESPONSE.
fn get_responses(processed: &[Vec<u8>]) -> usize {
    processed.iter().filter(|c| c[1] == 0xC0).count()
}

// ---- (a) apdu-exchange directly ---------------------------------------------------------------

#[test]
fn direct_short_apdus_complete_the_whole_flow() {
    let values = Values::new();
    let objects = values.objects();
    let mut card = Direct::new(applet(&values, &objects), Capabilities::SHORT_APDU);
    whole_flow(&mut card, &values);
    assert_every_operation_reached_the_keys(&card.applet);
    assert_eq!(chain_links(&card.sent), 4);
    // 7 for the certificate, 2 for the fingerprints, 1 per RSA response.
    assert_eq!(get_responses(&card.sent), 13);
}

#[test]
fn direct_extended_apdus_send_long_commands_whole_and_still_fetch_long_responses() {
    let values = Values::new();
    let objects = values.objects();
    let mut card = Direct::new(applet(&values, &objects), Capabilities::EXTENDED_APDU);
    whole_flow(&mut card, &values);
    assert_every_operation_reached_the_keys(&card.applet);
    assert_eq!(chain_links(&card.sent), 0);
    assert_eq!(get_responses(&card.sent), 13);
}

/// An ECDH command is at most 107 bytes, so only a small transport makes it chain.
#[test]
fn a_key_agreement_is_chained_in_small_pieces() {
    let values = Values::new();
    let objects = values.objects();
    let caps = Capabilities::SHORT_APDU.with_max_command(40);
    let mut card = Direct::new(applet(&values, &objects), caps);
    send(&mut card, &select());
    send(&mut card, &verify(&padded(PIN)));
    let peer = point(97);
    let data = exponentiation(&peer);
    let (answer, sw) = send(&mut card, &authenticate(ECC_P384, 0x9D, &data));
    assert_eq!(sw, 0x9000);
    assert_eq!(response_value(&answer), shared_secret(&peer));
    assert_eq!(chain_links(&card.sent), 3);
}

/// SP 800-73-5 Part 2 §3.2.4 rolls an interrupted chain back when ANOTHER command arrives. A chain begun
/// again with nothing in between looks like its continuation, so the first retry is refused (ROADMAP).
#[test]
fn a_chain_retried_at_once_after_a_line_failure_fails_once_more() {
    let values = Values::new();
    let objects = values.objects();
    let mut card = Direct::new(applet(&values, &objects), Capabilities::SHORT_APDU);
    send(&mut card, &select());
    send(&mut card, &verify(&padded(PIN)));
    card.fail_at = Some(card.sent.len() + 1);
    let block = pattern(256, 0x11);
    let data = challenge(&block);
    let sign = authenticate(RSA_2048, 0x9A, &data);
    let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 600]);
    let buffers = Buffers {
        command: &mut tx,
        response: &mut rx,
    };
    assert_eq!(
        exchange(&mut card, &sign, &Policy::DEFAULT, buffers, &mut out),
        Err(apdu_exchange::Error::Transport(LineFailed))
    );
    assert_eq!(send(&mut card, &sign).1, 0x6A80);
    let (answer, sw) = send(&mut card, &sign);
    assert_eq!(sw, 0x9000);
    assert_eq!(response_value(&answer), rsa_result(&block));
}

#[test]
fn what_the_card_does_not_build_is_refused_to_the_host_that_tries_it() {
    let values = Values::new();
    let objects = values.objects();
    let mut card = Direct::new(applet(&values, &objects), Capabilities::SHORT_APDU);
    send(&mut card, &select());

    // ENVELOPE in place of chaining.
    send(&mut card, &verify(&padded(PIN)));
    let data = challenge(&pattern(256, 0x11));
    let policy = Policy::DEFAULT.with_oversize(Oversize::Envelope);
    let sign = authenticate(RSA_2048, 0x9A, &data);
    assert_eq!(send_with(&mut card, &sign, &policy).1, 0x6D00);
}

// ---- logical channels -------------------------------------------------------------------------

/// The class byte of channel `n` (ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3).
fn channel_cla(n: u8) -> u8 {
    if n < 4 { n } else { 0x40 | (n - 4) }
}

fn on(n: u8, command: Command<'_>) -> Command<'_> {
    Command {
        cla: command.cla | channel_cla(n),
        ..command
    }
}

/// Opens two channels, one assigned by the card and one numbered by the host above 3, and on them selects,
/// verifies, reads a long object and signs through a command chain or an extended command, while the basic
/// channel stays unverified. The host is told what the card offers by `atr`, and every command goes through
/// `exchange_tracked`, which sends nothing on a channel it does not know to be open.
fn channel_flow<T: Transmit>(t: &mut T, atr: &[u8], values: &Values)
where
    T::Error: core::fmt::Debug,
{
    let atr = Atr::parse(atr).unwrap();
    let stated = Historical::parse(atr.historical_bytes())
        .unwrap()
        .card_capabilities()
        .unwrap();
    let policy = Policy::DEFAULT.for_stated(StatedCapabilities::from_sources(Some(stated), None));
    assert_eq!(policy.channels, ChannelSupport::FurtherInterindustry);

    let mut channels = LogicalChannels::new();
    let mut send = |command: &Command<'_>| {
        let (mut tx, mut rx, mut out) = ([0; 1024], [0; 4096], [0; 4096]);
        let buffers = Buffers {
            command: &mut tx,
            response: &mut rx,
        };
        let r = exchange_tracked(&mut channels, t, command, &policy, buffers, &mut out).unwrap();
        (r.data.to_vec(), r.status.0)
    };

    assert_eq!(send(&select()).1, 0x9000);
    let (number, sw) = send(&ManageChannel::OpenAssigned.command(0x00).unwrap());
    assert_eq!((number.as_slice(), sw), (&[1][..], 0x9000));
    let five = ManageChannel::Open(5).command(0x00).unwrap();
    assert_eq!(send(&five).1, 0x9000);

    // The certificate is long and read without the PIN; the fingerprints need it.
    let cert = tag_list(DataObject::PivAuthCert);
    let protected = tag_list(DataObject::Fingerprints);
    let block = pattern(256, 0x11);
    let data = challenge(&block);
    for n in [1, 5] {
        assert_eq!(send(&on(n, select())).1, 0x9000);
        assert_eq!(send(&on(n, get_data(&protected))).1, 0x6982);
        assert_eq!(send(&on(n, verify(&padded(PIN)))).1, 0x9000);
        assert_eq!(send(&on(n, get_data(&protected))).1, 0x9000);
        let (object, sw) = send(&on(n, get_data(&cert)));
        assert_eq!((object, sw), (ber(0x53, &values.cert), 0x9000));
        let (answer, sw) = send(&on(n, authenticate(RSA_2048, 0x9A, &data)));
        assert_eq!(sw, 0x9000);
        assert_eq!(response_value(&answer), rsa_result(&block));
    }
    // The basic channel was never verified.
    assert_eq!(send(&get_data(&protected)).1, 0x6982);
    for n in [1, 5] {
        let close = ManageChannel::CloseClaChannel
            .command(channel_cla(n))
            .unwrap();
        assert_eq!(send(&close).1, 0x9000);
    }
    assert!((1..20).all(|n| !channels.is_open(n)));
}

fn assert_channels_closed(applet: &PivApplet<'_, MockKeys>) {
    assert!(applet.is_selected() && !applet.is_pin_verified());
    assert!((1..20).all(|n| !applet.is_channel_open(n)));
}

#[test]
fn channels_direct_over_short_and_extended_apdus() {
    let atr = with_channel_capabilities(AtrSpec::DEFAULT);
    for caps in [Capabilities::SHORT_APDU, Capabilities::EXTENDED_APDU] {
        let values = Values::new();
        let objects = values.objects();
        let mut card = Direct::new(applet(&values, &objects), caps);
        channel_flow(&mut card, &atr, &values);
        assert_channels_closed(&card.applet);
    }
}

#[test]
fn channels_over_a_t1_and_a_t0_reader() {
    for t1 in [true, false] {
        let values = Values::new();
        let objects = values.objects();
        let atr = with_channel_capabilities(AtrSpec {
            first_protocol: t1.then_some(1),
            ..AtrSpec::DEFAULT
        });
        let contacts = Contacts::Card(Box::new(CardLine::new()));
        let bench = Bench::new(applet(&values, &objects), contacts, atr.clone());
        let mut scratch = [0; 271];
        let mut reader = Reader::new(bench, info(TPDU), &mut scratch);
        let mut buf = [0; 33];
        let parsed = reader
            .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
            .unwrap();
        reader
            .set_parameters_from_atr(&parsed, FiDiChoice::Default)
            .unwrap();
        let bench = if t1 {
            let params = Params::from_atr(&Atr::parse(&atr).unwrap())
                .unwrap()
                .unwrap();
            let mut t = T1Reader::new(reader, params).unwrap();
            channel_flow(&mut t, &atr, &values);
            t.into_reader().into_usb()
        } else {
            let mut t = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
            channel_flow(&mut t, &atr, &values);
            t.into_reader().into_usb()
        };
        assert_channels_closed(&bench.applet);
    }
}

/// A second `IccPowerOn` of a powered card is a warm reset (CCID 1.1 §6.1.1): `CardSession` starts over, the
/// application with it, so the channels the host had opened and verified are gone.
#[test]
fn a_warm_reset_closes_the_channels_over_a_t1_and_a_t0_reader() {
    for t1 in [true, false] {
        let values = Values::new();
        let objects = values.objects();
        let atr = with_channel_capabilities(AtrSpec {
            first_protocol: t1.then_some(1),
            ..AtrSpec::DEFAULT
        });
        let contacts = Contacts::Card(Box::new(CardLine::new()));
        let bench = Bench::new(applet(&values, &objects), contacts, atr.clone());
        let mut scratch = [0; 271];
        let mut reader = Reader::new(bench, info(TPDU), &mut scratch);
        let mut buf = [0; 33];
        let parsed = reader
            .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
            .unwrap();
        reader
            .set_parameters_from_atr(&parsed, FiDiChoice::Default)
            .unwrap();
        let mut reader = if t1 {
            let params = Params::from_atr(&Atr::parse(&atr).unwrap())
                .unwrap()
                .unwrap();
            let mut t = T1Reader::new(reader, params).unwrap();
            leave_a_channel_verified(&mut t);
            t.into_reader()
        } else {
            let mut t = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
            leave_a_channel_verified(&mut t);
            t.into_reader()
        };
        let applet = &reader.usb().applet;
        assert!(applet.is_channel_open(1) && applet.is_pin_verified_on(1));

        let mut buf = [0; 33];
        reader
            .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
            .unwrap();
        let bench = reader.into_usb();
        assert_eq!(card_line(&bench).resets.last(), Some(&ResetKind::Warm));
        assert!(!bench.applet.is_channel_open(1) && !bench.applet.is_pin_verified_on(1));
        assert!(!bench.applet.is_selected());
    }
}

/// Opens channel 1, selects and verifies on it, and leaves it so.
fn leave_a_channel_verified<T: Transmit>(t: &mut T)
where
    T::Error: core::fmt::Debug,
{
    let open = ManageChannel::Open(1).command(0x00).unwrap();
    let mut send = |command: &Command<'_>| {
        let (mut tx, mut rx, mut out) = ([0; 1024], [0; 4096], [0; 4096]);
        let buffers = Buffers {
            command: &mut tx,
            response: &mut rx,
        };
        let r = exchange(t, command, &Policy::DEFAULT, buffers, &mut out).unwrap();
        r.status.0
    };
    assert_eq!(send(&open), 0x9000);
    assert_eq!(send(&on(1, select())), 0x9000);
    assert_eq!(send(&on(1, verify(&padded(PIN)))), 0x9000);
}

// ---- (b) ccid-usb -----------------------------------------------------------------------------

fn apdu_contacts(extended: bool) -> Contacts {
    Contacts::Apdu {
        extended,
        block: 64,
        command: Vec::new(),
        rest: Vec::new(),
    }
}

/// Runs the whole flow on an APDU level reader; returns the bench.
fn apdu_level_flow<'a>(
    values: &'a Values,
    objects: &'a [(DataObject, &'a [u8])],
    features: u32,
) -> Bench<'a> {
    let bench = Bench::new(
        applet(values, objects),
        apdu_contacts(features == EXTENDED),
        atr_t1_ifsc_254(false),
    );
    let mut scratch = [0; 271];
    let mut reader = Reader::new(bench, info(features), &mut scratch);
    let mut atr = [0; 33];
    reader
        .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut atr)
        .unwrap();
    whole_flow(&mut reader, values);
    reader.into_usb()
}

#[test]
fn a_short_apdu_reader_completes_the_flow() {
    let values = Values::new();
    let objects = values.objects();
    let bench = apdu_level_flow(&values, &objects, SHORT);
    assert_every_operation_reached_the_keys(&bench.applet);
    assert_eq!(chain_links(&bench.processed), 4);
    assert_eq!(get_responses(&bench.processed), 13);
}

#[test]
fn an_extended_apdu_reader_completes_the_flow() {
    let values = Values::new();
    let objects = values.objects();
    let bench = apdu_level_flow(&values, &objects, EXTENDED);
    assert_every_operation_reached_the_keys(&bench.applet);
    assert_eq!(chain_links(&bench.processed), 0);
    assert_eq!(get_responses(&bench.processed), 13);
}

/// A TPDU level reader: ATR, parameters, `T1Reader`, the whole flow. Returns the bench.
fn t1_flow<'a>(
    values: &'a Values,
    objects: &'a [(DataObject, &'a [u8])],
    atr: Vec<u8>,
    wtx: bool,
    noise: Option<usize>,
) -> Bench<'a> {
    let params = Params::from_atr(&Atr::parse(&atr).unwrap())
        .unwrap()
        .unwrap();
    let mut line = CardLine::new();
    line.wtx = wtx;
    line.noise = noise;
    let contacts = Contacts::Card(Box::new(line));
    let bench = Bench::new(applet(values, objects), contacts, atr);
    let mut scratch = [0; 271];
    let mut reader = Reader::new(bench, info(TPDU), &mut scratch);
    let mut buf = [0; 33];
    let parsed = reader
        .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
        .unwrap();
    reader
        .set_parameters_from_atr(&parsed, FiDiChoice::Default)
        .unwrap();
    let mut t1 = T1Reader::new(reader, params).unwrap();
    whole_flow(&mut t1, values);
    t1.into_reader().into_usb()
}

fn blocks_and_bwi<'b>(bench: &'b Bench<'_>) -> (usize, &'b [u8]) {
    let line = card_line(bench);
    (line.blocks, &line.bwi_seen)
}

#[test]
fn a_tpdu_t1_reader_completes_the_flow_with_ifsc_32_and_254_and_with_crc() {
    for atr in [
        atr_t1_ifsc_32(),
        atr_t1_ifsc_254(false),
        atr_t1_ifsc_254(true),
    ] {
        let crc = Params::from_atr(&Atr::parse(&atr).unwrap())
            .unwrap()
            .unwrap()
            .edc
            == Edc::Crc;
        assert_eq!(crc, atr.len() == 8, "{atr:02X?}");
        let values = Values::new();
        let objects = values.objects();
        let bench = t1_flow(&values, &objects, atr, false, None);
        assert_every_operation_reached_the_keys(&bench.applet);
        // The host sends extended APDUs, so T=1 chains them and no command chaining is used.
        assert_eq!(chain_links(&bench.processed), 0);
        assert_eq!(get_responses(&bench.processed), 13);
    }
}

#[test]
fn waiting_time_extensions_of_the_card_reach_the_reader_as_bbwi() {
    let values = Values::new();
    let objects = values.objects();
    let bench = t1_flow(&values, &objects, atr_t1_ifsc_254(false), true, None);
    assert_every_operation_reached_the_keys(&bench.applet);
    let (_, bwi) = blocks_and_bwi(&bench);
    let extended = bwi.iter().map(|&b| usize::from(b == 3)).sum::<usize>();
    assert_eq!(extended, bench.processed.len());
}

/// One bit of one card block is flipped: the block is asked for again and the card runs no command twice.
#[test]
fn a_corrupted_t1_block_is_recovered_without_running_a_command_twice() {
    let values = Values::new();
    let objects = values.objects();
    let clean = t1_flow(&values, &objects, atr_t1_ifsc_32(), false, None);
    let (blocks, _) = blocks_and_bwi(&clean);
    for noisy in [1, 2, blocks / 2, blocks - 1] {
        let bench = t1_flow(&values, &objects, atr_t1_ifsc_32(), false, Some(noisy));
        assert_every_operation_reached_the_keys(&bench.applet);
        assert_eq!(bench.processed, clean.processed, "block {noisy}");
        assert!(blocks_and_bwi(&bench).0 > blocks, "block {noisy}");
    }
}

// ---- (c) T=0 ----------------------------------------------------------------------------------

/// A TPDU level reader with a T=0 card: ATR, parameters, `T0Reader`, the whole flow. Returns the bench.
fn t0_flow<'a>(values: &'a Values, objects: &'a [(DataObject, &'a [u8])], null: bool) -> Bench<'a> {
    let mut line = CardLine::new();
    line.null = null;
    let contacts = Contacts::Card(Box::new(line));
    let bench = Bench::new(applet(values, objects), contacts, atr_t0());
    let mut scratch = [0; 271];
    let mut reader = Reader::new(bench, info(TPDU), &mut scratch);
    let mut buf = [0; 33];
    let atr = reader
        .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
        .unwrap();
    reader
        .set_parameters_from_atr(&atr, FiDiChoice::Default)
        .unwrap();
    let mut t0 = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
    whole_flow(&mut t0, values);
    t0.into_reader().into_usb()
}

fn card_line<'b>(bench: &'b Bench<'_>) -> &'b CardLine {
    match &bench.contacts {
        Contacts::Card(line) => line,
        Contacts::Apdu { .. } => panic!("not a TPDU level bench"),
    }
}

#[test]
fn a_tpdu_t0_reader_completes_the_flow() {
    let values = Values::new();
    let objects = values.objects();
    let bench = t0_flow(&values, &objects, false);
    assert_every_operation_reached_the_keys(&bench.applet);
    // Without an ENVELOPE buffer the host chains, as with short APDUs.
    assert_eq!(chain_links(&bench.processed), 4);
    // The applet divides long responses itself, and is asked for the rest as often as over T=1.
    assert_eq!(get_responses(&bench.processed), 13);
    let line = card_line(&bench);
    assert_eq!(line.card.t0().unwrap().held_len(), 0);
    // The reader sent one GET RESPONSE more for each of the eleven commands with data that were answered with
    // data (SELECT, three GET DATA, seven GENERAL AUTHENTICATE): the card answers that one from what it holds.
    assert_eq!(line.tpdus.len(), bench.processed.len() + 11);
    assert_eq!(get_responses(&line.tpdus), 13 + 11);
}

#[test]
fn null_bytes_of_a_t0_card_do_not_disturb_the_flow() {
    let values = Values::new();
    let objects = values.objects();
    let bench = t0_flow(&values, &objects, true);
    assert_every_operation_reached_the_keys(&bench.applet);
    assert_eq!(card_line(&bench).nulls, bench.processed.len());
}

/// With an ENVELOPE buffer the reader takes extended APDUs, so the long commands go whole: the card side
/// collects each ENVELOPE string (ISO/IEC 7816-3:2006 §12.2.7, §12.2.8) and the applet sees one command.
#[test]
fn extended_commands_reach_the_applet_over_a_t0_reader_by_envelope() {
    let values = Values::new();
    let objects = values.objects();
    let contacts = Contacts::Card(Box::new(CardLine::new()));
    let bench = Bench::new(applet(&values, &objects), contacts, atr_t0());
    let mut scratch = [0; 271];
    let mut reader = Reader::new(bench, info(TPDU), &mut scratch);
    let mut buf = [0; 33];
    let atr = reader
        .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
        .unwrap();
    reader
        .set_parameters_from_atr(&atr, FiDiChoice::Default)
        .unwrap();
    let mut envelope = [0; 1024];
    let mut t0 = T0Reader::new(reader, T0Options::DEFAULT)
        .unwrap()
        .with_envelope_buffer(&mut envelope);
    whole_flow(&mut t0, &values);
    let bench = t0.into_reader().into_usb();

    assert_every_operation_reached_the_keys(&bench.applet);
    assert_eq!(chain_links(&bench.processed), 0);
    assert!(bench.processed.iter().all(|c| c[1] != 0xC2));
    // The four RSA operations have more than 255 data bytes: extended, with the Le `0000` the card supplies.
    let extended: Vec<&Vec<u8>> = bench.processed.iter().filter(|c| c.len() > 261).collect();
    assert_eq!(extended.len(), 4);
    for c in extended {
        let nc = usize::from(u16::from_be_bytes([c[5], c[6]]));
        assert_eq!((c[1], c[4], c.len()), (0x87, 0, nc + 9));
        assert_eq!(c[c.len() - 2..], [0, 0]);
    }
    // Each string is longer than 255 and shorter than 510 bytes: two ENVELOPE TPDUs.
    let line = card_line(&bench);
    assert_eq!(line.tpdus.iter().filter(|t| t[1] == 0xC2).count(), 8);
    assert_eq!(line.card.t0().unwrap().held_len(), 0);
}

/// SELECT over T=0 is `61xx` and then GET RESPONSE (ISO/IEC 7816-3:2006 §12.2.5): the TPDUs, byte for byte.
#[test]
fn a_t0_select_is_two_tpdus() {
    let values = Values::new();
    let objects = values.objects();
    let mut applet = applet(&values, &objects);
    let mut processed = Vec::new();
    let mut line = CardLine::powered(&atr_t0());
    let mut command = vec![0x00, 0xA4, 0x04, 0x00, 11];
    command.extend_from_slice(&PIV_AID);
    let first = line.tpdu(&command, &mut applet, &mut processed);
    assert_eq!(first, [0x61, 24]);
    let second = line.tpdu(&[0x00, 0xC0, 0x00, 0x00, 24], &mut applet, &mut processed);
    assert_eq!(second.len(), 26);
    assert_eq!((second[0], &second[24..]), (0x61, &[0x90, 0x00][..]));
    // The applet saw the SELECT alone, with the Le the card supplies.
    command.push(0x00);
    assert_eq!(processed, [command]);
}

/// The card holds the first 256 bytes of a long object and then meets a header the applet never sees. The
/// held bytes are dropped, and GET RESPONSE must not go on to the applet's next part as if they had been read.
#[test]
fn a_dropped_part_of_an_object_is_never_replaced_by_the_next_one() {
    let values = Values::new();
    let objects = values.objects();
    for between in [
        [0xFF, 0x20, 0x00, 0x00, 0x00],
        [0x00, 0x60, 0x00, 0x00, 0x00],
        [0x01, 0xC0, 0x00, 0x00, 0x00],
        [0x10, 0xC0, 0x00, 0x00, 0x00],
    ] {
        let mut applet = applet(&values, &objects);
        let mut processed = Vec::new();
        let mut line = CardLine::powered(&atr_t0());
        let mut select = vec![0x00, 0xA4, 0x04, 0x00, 11];
        select.extend_from_slice(&PIV_AID);
        line.tpdu(&select, &mut applet, &mut processed);
        let mut verify = vec![0x00, 0x20, 0x00, 0x80, 8];
        verify.extend_from_slice(&padded(PIN));
        assert_eq!(
            line.tpdu(&verify, &mut applet, &mut processed),
            [0x90, 0x00]
        );
        let mut get = vec![0x00, 0xCB, 0x3F, 0xFF, 5];
        get.extend(tag_list(DataObject::PivAuthCert));
        assert_eq!(line.tpdu(&get, &mut applet, &mut processed), [0x61, 0x00]);
        let seen = processed.len();

        let mut header = |line: &mut CardLine, header: [u8; 5]| -> Vec<u8> {
            header
                .iter()
                .flat_map(|&b| line.character(b, &mut applet, &mut processed))
                .collect()
        };
        header(&mut line, between);
        let after = header(&mut line, [0x00, 0xC0, 0x00, 0x00, 0x00]);
        assert_eq!(
            after,
            [0x69, 0x85],
            "after {between:02X?}: {} bytes",
            after.len()
        );
        assert_eq!(processed.len(), seen, "after {between:02X?}");
    }
}

// ---- (d) PPS ----------------------------------------------------------------------------------

/// A TPDU level reader that leaves the PPS to the host: the card offers T=0 and T=1 and `D` = 4 (CONSTRUCTED),
/// the host negotiates with `Reader::negotiate_pps`, the card's session answers, and the whole flow runs over the
/// protocol agreed, at the speed agreed.
#[test]
fn a_reader_without_its_own_pps_negotiates_with_the_card_and_completes_the_flow() {
    let atr = encode(&AtrSpec {
        ta1: Some(0x13),
        first_protocol: Some(0),
        groups: &[t1_group(false)],
        ..AtrSpec::DEFAULT
    });
    let parsed = Atr::parse(&atr).unwrap();
    for protocol in [0, 1] {
        let values = Values::new();
        let objects = values.objects();
        let params = Params::from_atr(&parsed).unwrap().unwrap();
        let contacts = Contacts::Card(Box::new(CardLine::new()));
        let bench = Bench::new(applet(&values, &objects), contacts, atr.clone());
        let mut scratch = [0; 271];
        let mut reader = Reader::new(bench, info(TPDU_HOST_PPS), &mut scratch);
        let mut buf = [0; MAX_ATR_LEN];
        let seen = reader
            .power_on_atr(ccid_usb::proto::PowerSelect::Automatic, &mut buf)
            .unwrap();
        let outcome = reader
            .negotiate_pps(&seen, Some(protocol), FiDiChoice::Indicated)
            .unwrap();
        assert!(
            matches!(outcome, PpsOutcome::Negotiated { protocol: p, .. } if p == protocol),
            "{outcome:?}"
        );
        let bench = if protocol == 0 {
            let mut t0 = T0Reader::new(reader, T0Options::DEFAULT).unwrap();
            whole_flow(&mut t0, &values);
            t0.into_reader().into_usb()
        } else {
            let mut t1 = T1Reader::new(reader, params).unwrap();
            whole_flow(&mut t1, &values);
            t1.into_reader().into_usb()
        };
        assert_every_operation_reached_the_keys(&bench.applet);
        let line = card_line(&bench);
        assert_eq!(line.card.protocol(), Some(protocol));
        assert_eq!(
            line.speed,
            Some(Speed::Values(FiDi::from_byte(0x13).unwrap()))
        );
    }
}
