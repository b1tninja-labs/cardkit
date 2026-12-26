//! ICCD 1.0: bulk (§6.1) and control transfers, versions A and B (§6.2). Every byte string is
//! `constructed` from the tables of ICCD 1.0; the standard prints no hex dump of any message.

mod common;

use std::collections::VecDeque;

use apdu_exchange::Transmit;
use ccid_usb::{
    ApduLevel, IccdControl, IccdControlInfo, IccdError, IccdPresence, IccdReader, IccdSlotStatus,
    IccdVersion, ReaderInfo, SetupError, UsbClassControl, UsbClassInterrupt,
};
use common::{
    MockError, OFF_FEATURES, OFF_MAX_MESSAGE, Script, Step, assemble, blob, blob_with_class,
    ccid_iccd_bulk, data_block, h, slot_status, xfr,
};

/// The ICCD class descriptor with `dwFeatures` and `dwMaxCCIDMessageLength` replaced.
fn class(features: u32, max: u32) -> Vec<u8> {
    let mut d = ccid_iccd_bulk();
    d[OFF_FEATURES..OFF_FEATURES + 4].copy_from_slice(&features.to_le_bytes());
    d[OFF_MAX_MESSAGE..OFF_MAX_MESSAGE + 4].copy_from_slice(&max.to_le_bytes());
    d
}

const SHORT: u32 = 0x0002_0840;
const EXTENDED: u32 = 0x0004_0840;

/// Interface 1, no endpoints, protocol 01h or 02h.
fn control_blob(protocol: u8, features: u32, max: u32) -> Vec<u8> {
    let mut interface = h("09 04 01 00 00 0B 00 00 00");
    interface[7] = protocol;
    assemble(&[&interface, &class(features, max)])
}

enum Ctl {
    Out([u8; 8], Vec<u8>),
    In([u8; 8], Vec<u8>),
    Fail(MockError),
    Claim(usize),
    Wait(u32),
    Interrupt(Option<Vec<u8>>),
    /// An Interrupt-IN that reports this many bytes whatever it wrote.
    InterruptClaim(usize),
}

struct Pipe(VecDeque<Ctl>);

impl Pipe {
    fn finish(&self) {
        assert!(self.0.is_empty(), "{} steps not used", self.0.len());
    }
}

impl UsbClassControl for Pipe {
    type Error = MockError;

    fn class_out(&mut self, setup: [u8; 8], data: &[u8]) -> Result<(), MockError> {
        match self.0.pop_front() {
            Some(Ctl::Out(s, d)) => {
                assert_eq!((setup, data), (s, &d[..]), "control-OUT differs");
                Ok(())
            }
            Some(Ctl::Fail(e)) => Err(e),
            _ => panic!("unexpected control-OUT {setup:02X?} {data:02X?}"),
        }
    }

    fn class_in(&mut self, setup: [u8; 8], buf: &mut [u8]) -> Result<usize, MockError> {
        match self.0.pop_front() {
            Some(Ctl::In(s, d)) => {
                assert_eq!(setup, s, "control-IN setup differs");
                assert_eq!(buf.len(), usize::from(u16::from_le_bytes([s[6], s[7]])));
                buf[..d.len()].copy_from_slice(&d);
                Ok(d.len())
            }
            Some(Ctl::Claim(n)) => Ok(n),
            Some(Ctl::Fail(e)) => Err(e),
            _ => panic!("unexpected control-IN {setup:02X?}"),
        }
    }

    fn wait_ms(&mut self, milliseconds: u32) {
        match self.0.pop_front() {
            Some(Ctl::Wait(ms)) => assert_eq!(milliseconds, ms),
            _ => panic!("unexpected wait of {milliseconds} ms"),
        }
    }
}

fn pipe(steps: Vec<Ctl>) -> Pipe {
    Pipe(steps.into())
}

fn setup(s: &str) -> [u8; 8] {
    h(s).try_into().expect("8 bytes")
}

fn out(s: &str, data: &[u8]) -> Ctl {
    Ctl::Out(setup(s), data.to_vec())
}

fn input(s: &str, data: &[u8]) -> Ctl {
    Ctl::In(setup(s), data.to_vec())
}

/// Version A `GET_ICC_STATUS` answering `status`.
fn status(status: u8) -> Ctl {
    input("A1 A0 00 00 01 00 01 00", &[status])
}

/// `DATA_BLOCK` with `wLength`.
fn block(wlength: u16, data: &[u8]) -> Ctl {
    let mut s = setup("A1 6F 00 00 01 00 00 00");
    s[6..].copy_from_slice(&wlength.to_le_bytes());
    Ctl::In(s, data.to_vec())
}

/// `XFR_BLOCK` with `bLevelParameter`.
fn xfr_block(level: u8, data: &[u8]) -> Ctl {
    let mut s = setup("21 65 00 00 01 00 00 00");
    s[3] = level;
    s[6..].copy_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    Ctl::Out(s, data.to_vec())
}

fn run<T>(
    protocol: u8,
    features: u32,
    max: u32,
    steps: Vec<Ctl>,
    test: impl FnOnce(&mut IccdControl<'_, Pipe>) -> T,
) -> T {
    let info = IccdControlInfo::from_configuration(&control_blob(protocol, features, max)).unwrap();
    let mut scratch = [0u8; 300];
    let mut card = IccdControl::new(pipe(steps), info, &mut scratch);
    let result = test(&mut card);
    card.usb().finish();
    result
}

fn transmit(
    card: &mut IccdControl<'_, Pipe>,
    command: &[u8],
) -> Result<Vec<u8>, IccdError<MockError>> {
    let mut out = [0u8; 600];
    card.transmit(command, &mut out).map(|n| out[..n].to_vec())
}

fn status_of(card: &mut IccdControl<'_, Pipe>) -> Result<IccdSlotStatus, IccdError<MockError>> {
    card.slot_status()
}

const APDU: [u8; 5] = [0x00, 0xB0, 0x00, 0x00, 0x04];

#[test]
fn the_bulk_descriptor_builds_an_iccd_reader_and_others_do_not() {
    let info = ReaderInfo::from_iccd_bulk_configuration(&blob_with_class(&ccid_iccd_bulk()));
    assert_eq!(info.unwrap().level, ApduLevel::Short);
    assert_eq!(
        ReaderInfo::from_iccd_bulk_configuration(&blob()),
        Err(SetupError::NoIccdInterface)
    );
}

#[test]
fn a_bulk_iccd_powers_on_with_01h_powers_off_and_exchanges() {
    let info =
        ReaderInfo::from_iccd_bulk_configuration(&blob_with_class(&ccid_iccd_bulk())).unwrap();
    let usb = Script::new(vec![
        Step::Out(h("63 00 00 00 00 00 00 00 00 00")),
        Step::In(slot_status(0, 0, 1, 0, 0)),
        Step::Out(h("62 00 00 00 00 00 01 01 00 00")),
        Step::In(data_block(0, 1, 0, 0, 0, &h("3B 80 01 81"))),
        Step::Out(xfr(0, 2, 0, &APDU)),
        Step::In(data_block(0, 2, 0, 0, 0, &h("90 00"))),
    ]);
    let mut scratch = [0u8; 300];
    let mut card = IccdReader::new(usb, info, &mut scratch);
    card.power_off().unwrap();
    let mut atr = [0u8; 33];
    assert_eq!(card.power_on(&mut atr).unwrap(), 4);
    let mut out = [0u8; 8];
    assert_eq!(card.transmit(&APDU, &mut out).unwrap(), 2);
    assert!(!card.capabilities().reader_resolves);
    card.usb().finish();
}

#[test]
fn a_bulk_iccd_chains_command_and_response_at_extended_level() {
    let info =
        ReaderInfo::from_iccd_bulk_configuration(&blob_with_class(&class(EXTENDED, 271))).unwrap();
    let command = [0x55u8; 300];
    let usb = Script::new(vec![
        Step::Out(xfr(0, 0, 1, &command[..261])),
        Step::In(data_block(0, 0, 0, 0, 0x10, &[])),
        Step::Out(xfr(0, 1, 2, &command[261..])),
        Step::In(data_block(0, 1, 0, 0, 1, &[1, 2])),
        Step::Out(xfr(0, 2, 0x10, &[])),
        Step::In(data_block(0, 2, 0, 0, 2, &h("90 00"))),
    ]);
    let mut scratch = [0u8; 300];
    let mut card = IccdReader::new(usb, info, &mut scratch);
    let mut out = [0u8; 8];
    assert_eq!(card.transmit(&command, &mut out).unwrap(), 4);
    assert_eq!(out[..4], [1, 2, 0x90, 0x00]);
    card.usb().finish();
}

#[test]
fn the_control_descriptor_is_read() {
    let info = IccdControlInfo::from_configuration(&control_blob(2, EXTENDED, 261)).unwrap();
    assert_eq!(
        (
            info.version,
            info.interface_number,
            info.level,
            info.max_message_length
        ),
        (IccdVersion::B, 1, ApduLevel::Extended, 261)
    );
    let info = IccdControlInfo::from_configuration(&control_blob(1, SHORT, 261)).unwrap();
    assert_eq!(
        (info.version, info.level),
        (IccdVersion::A, ApduLevel::Short)
    );
    assert_eq!(
        IccdControlInfo::from_configuration(&blob()),
        Err(SetupError::NoIccdInterface)
    );
}

#[test]
fn a_character_level_or_tiny_control_descriptor_is_refused() {
    assert!(matches!(
        IccdControlInfo::from_configuration(&control_blob(1, 0x0000_0840, 261)),
        Err(SetupError::UnsupportedExchangeLevel(_))
    ));
    assert_eq!(
        IccdControlInfo::from_configuration(&control_blob(2, SHORT, 3)),
        Err(SetupError::MaxMessageLengthTooSmall(3))
    );
}

#[test]
fn version_a_power_off_and_on_use_the_setup_packets_of_the_tables() {
    let steps = vec![
        out("21 63 00 00 01 00 00 00", &[]),
        input("A1 62 00 00 01 00 05 01", &h("3B 80 01 81")),
    ];
    run(1, SHORT, 261, steps, |card| {
        card.power_off().unwrap();
        let mut atr = [0u8; 33];
        assert_eq!(card.power_on(&mut atr).unwrap(), 4);
        assert_eq!(atr[..4], [0x3B, 0x80, 0x01, 0x81]);
    });
}

#[test]
fn version_a_polls_while_busy_then_reads_the_response() {
    let steps = vec![
        xfr_block(0, &APDU),
        status(0x40),
        Ctl::Wait(10),
        status(0x41),
        Ctl::Wait(10),
        status(0x10),
        block(261, &h("01 02 03 04 90 00")),
    ];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r.unwrap(), h("01 02 03 04 90 00"));
}

#[test]
fn version_a_status_words_only_asks_for_two_bytes() {
    let steps = vec![xfr_block(0, &APDU), status(0x20), block(2, &h("6A 82"))];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r.unwrap(), h("6A 82"));
    let steps = vec![xfr_block(0, &APDU), status(0x20), block(2, &h("6A"))];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::DataStageLength(1)));
}

#[test]
fn version_a_chains_the_command_and_the_response() {
    let command: Vec<u8> = (0..10).collect();
    let steps = vec![
        xfr_block(1, &command[..4]),
        status(0x11),
        xfr_block(3, &command[4..8]),
        status(0x13),
        xfr_block(2, &command[8..]),
        status(0x11),
        block(4, &[1, 2, 3, 4]),
        status(0x13),
        block(4, &[5, 6, 7, 8]),
        status(0x12),
        block(4, &h("90 00")),
    ];
    let r = run(1, EXTENDED, 4, steps, |card| transmit(card, &command));
    assert_eq!(r.unwrap(), h("01 02 03 04 05 06 07 08 90 00"));
}

#[test]
fn version_a_refuses_a_wrong_status_byte_and_a_mute_card() {
    let command = [0u8; 8];
    let steps = vec![xfr_block(1, &command[..4]), status(0x13)];
    let r = run(1, EXTENDED, 4, steps, |card| transmit(card, &command));
    assert_eq!(r, Err(IccdError::UnexpectedStatusByte(0x13)));
    // 12h ends a chain that was never begun
    let steps = vec![xfr_block(0, &APDU), status(0x12)];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::UnexpectedStatusByte(0x12)));
    let steps = vec![xfr_block(0, &APDU), status(0x80)];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::CardMute));
}

#[test]
fn the_poll_bound_is_exact() {
    let steps = vec![
        xfr_block(0, &APDU),
        status(0x40),
        Ctl::Wait(10),
        status(0x40),
        Ctl::Wait(10),
        status(0x40),
    ];
    let r = run(1, SHORT, 261, steps, |card| {
        card.set_max_polls(2);
        transmit(card, &APDU)
    });
    assert_eq!(r, Err(IccdError::PollLimit { limit: 2 }));
}

#[test]
fn a_command_over_the_message_length_is_refused_unsent_at_short_level() {
    let r = run(1, SHORT, 4, vec![], |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::CommandTooLarge { needed: 5, max: 4 }));
}

#[test]
fn control_answers_that_do_not_fit_are_errors() {
    let steps = vec![
        xfr_block(0, &APDU),
        status(0x10),
        block(261, &h("01 90 00")),
    ];
    run(1, SHORT, 261, steps, |card| {
        let mut out = [0u8; 2];
        assert_eq!(
            card.transmit(&APDU, &mut out),
            Err(IccdError::ResponseTooLarge {
                needed: 3,
                capacity: 2
            })
        );
    });
    let steps = vec![xfr_block(0, &APDU), Ctl::Claim(2)];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(
        r,
        Err(IccdError::TransportLength {
            reported: 2,
            capacity: 1
        })
    );
    // dwMaxCCIDMessageLength 400 needs a wLength above the 300 byte scratch buffer
    let steps = vec![xfr_block(0, &APDU), status(0x10)];
    let r = run(1, SHORT, 400, steps, |card| transmit(card, &APDU));
    assert_eq!(
        r,
        Err(IccdError::BufferTooSmall {
            needed: 400,
            capacity: 300
        })
    );
    let steps = vec![Ctl::Fail(MockError(7))];
    let r = run(1, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::Transport(MockError(7))));
}

#[test]
fn version_b_power_on_sends_breserved_01h_and_reads_the_atr() {
    let steps = vec![
        out("21 63 00 00 01 00 00 00", &[]),
        out("21 62 01 00 01 00 00 00", &[]),
        block(262, &h("00 3B 80 01 81")),
    ];
    run(2, SHORT, 261, steps, |card| {
        card.power_off().unwrap();
        let mut atr = [0u8; 33];
        assert_eq!(card.power_on(&mut atr).unwrap(), 4);
        assert_eq!(atr[..4], [0x3B, 0x80, 0x01, 0x81]);
    });
}

#[test]
fn version_b_waits_the_delay_it_is_told_to() {
    let steps = vec![
        xfr_block(0, &APDU),
        block(262, &h("80 78 00")),
        Ctl::Wait(1200),
        block(262, &h("80 00 00")),
        Ctl::Wait(10),
        block(262, &h("00 90 00")),
    ];
    let r = run(2, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r.unwrap(), h("90 00"));
    let steps = vec![
        xfr_block(0, &APDU),
        block(262, &h("80 01 00")),
        Ctl::Wait(10),
        block(262, &h("80 01 00")),
    ];
    let r = run(2, SHORT, 261, steps, |card| {
        card.set_max_polls(1);
        transmit(card, &APDU)
    });
    assert_eq!(r, Err(IccdError::PollLimit { limit: 1 }));
}

#[test]
fn version_b_chains_the_command_and_the_response() {
    let command: Vec<u8> = (0..10).collect();
    let steps = vec![
        xfr_block(1, &command[..4]),
        block(5, &[0x10]),
        xfr_block(3, &command[4..8]),
        block(5, &[0x10]),
        xfr_block(2, &command[8..]),
        block(5, &h("01 01 02 03 04")),
        xfr_block(0x10, &[]),
        block(5, &h("03 05 06 07 08")),
        xfr_block(0x10, &[]),
        block(5, &h("02 90 00")),
    ];
    let r = run(2, EXTENDED, 4, steps, |card| transmit(card, &command));
    assert_eq!(r.unwrap(), h("01 02 03 04 05 06 07 08 90 00"));
}

#[test]
fn version_b_refuses_types_and_empty_blocks_that_do_not_fit_the_state() {
    let steps = vec![xfr_block(0, &APDU), block(262, &h("02 90 00"))];
    let r = run(2, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::UnexpectedResponseType(0x02)));
    let command = [0u8; 8];
    let steps = vec![xfr_block(1, &command[..4]), block(5, &h("00 90 00"))];
    let r = run(2, EXTENDED, 4, steps, |card| transmit(card, &command));
    assert_eq!(r, Err(IccdError::UnexpectedResponseType(0x00)));
    let steps = vec![xfr_block(0, &APDU), block(262, &[0x01])];
    let r = run(2, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(r, Err(IccdError::DataStageLength(1)));
}

#[test]
fn version_b_status_information_is_a_failure_with_status_and_error() {
    // 40h: bmCommandStatus 1, XFR_OVERRUN (FCh), bReserved
    let steps = vec![xfr_block(0, &APDU), block(262, &h("40 40 FC 00"))];
    let r = run(2, SHORT, 261, steps, |card| transmit(card, &APDU));
    assert_eq!(
        r,
        Err(IccdError::CommandFailed {
            status: 0x40,
            error: 0xFC
        })
    );
}

#[test]
fn slot_status_is_a_version_b_request_of_three_bytes() {
    let steps = vec![input("A1 81 00 00 01 00 03 00", &h("02 00 00"))];
    let r = run(2, SHORT, 261, steps, status_of);
    assert_eq!(
        r,
        Ok(IccdSlotStatus {
            status: 2,
            error: 0
        })
    );
    let r = run(1, SHORT, 261, vec![], status_of);
    assert_eq!(r, Err(IccdError::NotInVersionA));
}

#[test]
fn control_capabilities_follow_the_level() {
    run(1, SHORT, 261, vec![], |card| {
        let c = card.capabilities();
        assert_eq!(
            (c.max_command, c.max_response, c.extended, c.reader_resolves),
            (261, 258, false, false)
        );
    });
    run(2, EXTENDED, 261, vec![], |card| {
        let c = card.capabilities();
        assert_eq!((c.extended, c.reader_resolves), (true, false));
    });
}

impl UsbClassInterrupt for Pipe {
    fn class_interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, MockError> {
        match self.0.pop_front() {
            Some(Ctl::Interrupt(Some(d))) => {
                buf[..d.len()].copy_from_slice(&d);
                Ok(Some(d.len()))
            }
            Some(Ctl::Interrupt(None)) => Ok(None),
            Some(Ctl::InterruptClaim(n)) => Ok(Some(n)),
            Some(Ctl::Fail(e)) => Err(e),
            _ => panic!("unexpected interrupt read"),
        }
    }
}

/// constructed: `50h` then `bmSlotIccState`. ICCD 1.0 Table 6.3-1.
const PRESENT_CHANGED: [u8; 2] = [0x50, 0x03];
const GONE_CHANGED: [u8; 2] = [0x50, 0x02];
const PRESENT: [u8; 2] = [0x50, 0x01];

#[test]
fn a_bulk_iccd_reports_virtual_insertion_and_removal() {
    let info = ReaderInfo::from_iccd_bulk_configuration(&assemble(&[
        &h("09 04 00 00 03 0B 00 00 04"),
        &ccid_iccd_bulk(),
        &h("07 05 01 02 40 00 00"),
        &h("07 05 82 02 40 00 00"),
        &h("07 05 83 03 08 00 FF"),
    ]))
    .unwrap();
    let one = |bytes: Option<&[u8]>| {
        let steps = vec![Step::Interrupt(bytes.map(<[u8]>::to_vec))];
        let mut scratch = [0u8; 271];
        let mut card = IccdReader::new(Script::new(steps), info, &mut scratch);
        let got = card.poll_presence();
        card.usb().finish();
        got.map(|p| p.map(|p| (p.present, p.changed)))
    };
    assert_eq!(one(Some(&PRESENT_CHANGED)), Ok(Some((true, true))));
    assert_eq!(one(Some(&GONE_CHANGED)), Ok(Some((false, true))));
    assert_eq!(one(Some(&PRESENT)), Ok(Some((true, false))));
    // the bits above the two are zero by ICCD 1.0 and ignored here
    assert_eq!(one(Some(&[0x50, 0xFC])), Ok(Some((false, false))));
    assert_eq!(one(None), Ok(None));
    assert!(matches!(one(Some(&[0x50])), Err(ccid_usb::Error::Frame(_))));
    // HardwareError is not an ICCD message
    assert!(matches!(
        one(Some(&[0x51, 0x00, 0x00, 0x01])),
        Err(ccid_usb::Error::Frame(_))
    ));
}

/// What `poll_presence` of a control ICCD of `protocol` answers to `steps`.
// the method path the lint asks for is not general over the lifetime of IccdControl
#[allow(clippy::redundant_closure_for_method_calls)]
fn presence_of(
    protocol: u8,
    steps: Vec<Ctl>,
) -> Result<Option<IccdPresence>, IccdError<MockError>> {
    run(protocol, SHORT, 261, steps, |card| card.poll_presence())
}

#[test]
fn a_version_b_iccd_reports_virtual_insertion_and_removal() {
    let got = presence_of(2, vec![Ctl::Interrupt(Some(GONE_CHANGED.to_vec()))]);
    let got = got.unwrap().unwrap();
    assert_eq!((got.present, got.changed), (false, true));
    let got = presence_of(2, vec![Ctl::Interrupt(Some(PRESENT.to_vec()))]);
    let got = got.unwrap().unwrap();
    assert_eq!((got.present, got.changed), (true, false));
    assert_eq!(presence_of(2, vec![Ctl::Interrupt(None)]), Ok(None));
    assert!(matches!(
        presence_of(2, vec![Ctl::Interrupt(Some(vec![0x50]))]),
        Err(IccdError::Interrupt(_))
    ));
    assert_eq!(
        presence_of(2, vec![Ctl::InterruptClaim(65)]),
        Err(IccdError::TransportLength {
            reported: 65,
            capacity: 64
        })
    );
    assert_eq!(
        presence_of(2, vec![Ctl::Fail(MockError(7))]),
        Err(IccdError::Transport(MockError(7)))
    );
}

#[test]
fn a_version_a_iccd_has_no_interrupt_pipe() {
    assert_eq!(presence_of(1, vec![]), Err(IccdError::NotInVersionA));
}

#[test]
fn the_interrupt_endpoint_of_a_version_b_descriptor_is_read() {
    let endpoint = h("07 05 83 03 08 00 FF");
    for (protocol, expected) in [(2, Some((0x83, 8))), (1, None)] {
        let mut interface = h("09 04 01 00 01 0B 00 00 00");
        interface[7] = protocol;
        let blob = assemble(&[&interface, &class(SHORT, 261), &endpoint]);
        let info = IccdControlInfo::from_configuration(&blob).unwrap();
        let got = info.interrupt_in.map(|e| (e.address, e.max_packet_size));
        assert_eq!(got, expected, "protocol {protocol}");
    }
}
