//! MANAGE CHANNEL and logical channels against the host side: `apdu-exchange::exchange_tracked` with its
//! `LogicalChannels` record talks to the applet, and after every command that reaches the card the host's
//! record and the card's channels must be the same. ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1, §7.1.2;
//! SP 800-73-5 Part 2 §2.4.2. Every command is CONSTRUCTED, the PIN is a constructed test value and the key
//! results are a constant pattern, no cryptography.

mod common;

use apdu_core::{Command, ManageChannel, StatusWord, assigned_channel};
use apdu_exchange::{Buffers, GetResponseCla, LogicalChannels, Policy, exchange, exchange_tracked};
use common::{CHUID_TAG_LIST, Card};
use piv_applet::{KeyBackend, KeyError, LOGICAL_CHANNELS, PivApplet};
use piv_model::{AlgorithmId, KeyRef, MechanismId, PIV_AID};

const PIN: &[u8] = b"123456\xFF\xFF";
const WRONG: &[u8] = b"999999\xFF\xFF";
const LONG: usize = 700;

/// Answers every operation with as many `A5` bytes as the room given.
#[derive(Default)]
struct Keys {
    calls: usize,
}

impl KeyBackend for Keys {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls += 1;
        out.fill(0xA5);
        Ok(out.len())
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }
}

/// The card, and the host's record of its channels.
struct Host<'a> {
    card: Card<'a, Keys>,
    channels: LogicalChannels,
}

impl Host<'_> {
    fn new(chuid: &[u8]) -> Host<'_> {
        let applet = PivApplet::new()
            .with_chuid(chuid)
            .unwrap()
            .with_pin(&PIN[..6], 3)
            .unwrap()
            .with_backend(Keys::default());
        Host {
            card: Card {
                applet,
                sent: Vec::new(),
            },
            channels: LogicalChannels::new(),
        }
    }

    /// Through `exchange_tracked`, which refuses a channel not recorded open; then both sides must agree.
    fn send(&mut self, command: &Command<'_>) -> (Vec<u8>, u16) {
        let (mut tx, mut rx, mut out) = ([0; 600], [0; 600], [0; 2048]);
        let buffers = Buffers {
            command: &mut tx,
            response: &mut rx,
        };
        let r = exchange_tracked(
            &mut self.channels,
            &mut self.card,
            command,
            &Policy::DEFAULT,
            buffers,
            &mut out,
        )
        .unwrap();
        let answer = (r.data.to_vec(), r.status.0);
        for n in 0..u8::try_from(LOGICAL_CHANNELS).unwrap() {
            assert_eq!(
                self.channels.is_open(n),
                self.card.applet.is_channel_open(n),
                "channel {n} after {command:?}"
            );
        }
        answer
    }

    fn sw(&mut self, command: &Command<'_>) -> u16 {
        self.send(command).1
    }

    /// One APDU straight into the applet, for what the host side would not send.
    fn raw(&mut self, command: &[u8]) -> u16 {
        let mut out = [0; 258];
        let n = self.card.applet.process(command, &mut out).unwrap();
        u16::from_be_bytes([out[n - 2], out[n - 1]])
    }

    /// MANAGE CHANNEL with the open function, P2 `00`, issued on the basic channel.
    fn open_assigned(&mut self) -> u8 {
        let command = ManageChannel::OpenAssigned.command(0x00).unwrap();
        let (data, status) = self.send(&command);
        assigned_channel(&apdu_core::Response {
            data: &data,
            status: StatusWord(status),
        })
        .unwrap()
    }

    fn manage(&mut self, form: ManageChannel, cla: u8) -> u16 {
        self.sw(&form.command(cla).unwrap())
    }

    fn open_channels(&self) -> Vec<u8> {
        (0..=255)
            .filter(|&n| self.card.applet.is_channel_open(n))
            .collect()
    }
}

/// The class byte of channel `n` with no chaining and no secure messaging.
fn cla(n: u8) -> u8 {
    if n < 4 { n } else { 0x40 | (n - 4) }
}

fn select(n: u8) -> Command<'static> {
    Command::new(cla(n), 0xA4, 0x04, 0x00)
        .with_data(&PIV_AID)
        .with_le(256)
}

fn get_chuid(n: u8) -> Command<'static> {
    Command::new(cla(n), 0xCB, 0x3F, 0xFF)
        .with_data(&CHUID_TAG_LIST)
        .with_le(256)
}

fn verify(n: u8, pin: &[u8]) -> Command<'_> {
    Command::new(cla(n), 0x20, 0x00, 0x80).with_data(pin)
}

/// `7C { 82 00, 81 <32 bytes> }`: an ECDSA P-256 signature with `key`.
fn sign(n: u8, key: u8) -> Command<'static> {
    const DATA: [u8; 38] = {
        let mut d = [0x11; 38];
        d[0] = 0x7C;
        d[1] = 36;
        d[2] = 0x82;
        d[3] = 0;
        d[4] = 0x81;
        d[5] = 32;
        d
    };
    Command::new(cla(n), 0x87, 0x11, key)
        .with_data(&DATA)
        .with_le(256)
}

fn verified(host: &Host<'_>) -> Vec<u8> {
    (0..20)
        .filter(|&n| host.card.applet.is_pin_verified_on(n))
        .collect()
}

#[test]
fn a_card_assigned_channel_is_the_lowest_free_one() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    assert_eq!(
        (h.open_assigned(), h.open_assigned(), h.open_assigned()),
        (1, 2, 3)
    );
    assert_eq!(h.manage(ManageChannel::Close(2), 0x00), 0x9000);
    assert_eq!(h.open_assigned(), 2);
    assert_eq!(h.open_channels(), [0, 1, 2, 3]);
}

#[test]
fn all_nineteen_channels_open_in_both_class_forms_and_then_there_is_no_more() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    for n in 1..=19 {
        assert_eq!(h.manage(ManageChannel::Open(n), 0x00), 0x9000, "{n}");
        assert_eq!(h.sw(&select(n)), 0x9000, "{n}");
        assert!(h.card.applet.is_selected_on(n));
    }
    assert_eq!(
        h.sw(&ManageChannel::OpenAssigned.command(0x00).unwrap()),
        0x6A81
    );
    assert_eq!(h.sw(&verify(19, PIN)), 0x9000);
    assert_eq!(verified(&h), [19]);
    assert_eq!(h.sw(&get_chuid(19)), 0x9000);
    assert!(
        !h.card.applet.is_selected(),
        "the basic channel selected nothing"
    );
}

#[test]
fn a_completed_select_opens_the_channel_it_names() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    // Another application, on a channel not open: not completed, so nothing is opened.
    let other = Command::new(0x02, 0xA4, 0x04, 0x00)
        .with_data(&[0xA0, 1, 2, 3, 4])
        .with_le(256);
    assert_eq!(h.sw(&other), 0x6A82);
    assert_eq!(h.raw(&[0x12, 0xA4, 0x04, 0x00]), 0x6E00, "a chaining class");
    assert_eq!(h.open_channels(), [0]);
    assert_eq!(h.sw(&select(2)), 0x9000);
    assert_eq!(h.open_channels(), [0, 2]);
    assert!(h.card.applet.is_selected_on(2) && !h.card.applet.is_selected());
    assert_eq!(h.sw(&get_chuid(2)), 0x9000);
}

#[test]
fn a_command_on_a_channel_not_open_is_6881_and_costs_nothing() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    assert_eq!(h.sw(&select(0)), 0x9000);
    for command in [
        &[0x01, 0xCB, 0x3F, 0xFF][..],
        &[
            0x01, 0x20, 0x00, 0x80, 8, b'9', b'9', b'9', b'9', b'9', b'9', 0xFF, 0xFF,
        ],
        &[0x41, 0x87, 0x11, 0x9E],
        &[0x01, 0xC0, 0x00, 0x00, 0x00],
        &[0x01, 0x70, 0x00, 0x02],
    ] {
        assert_eq!(h.raw(command), 0x6881, "{command:02X?}");
    }
    assert_eq!(h.card.applet.pin_retries_left(), Some(3));
    assert_eq!(h.card.applet.backend().calls, 0);
    assert_eq!(h.open_channels(), [0]);
}

#[test]
fn a_channel_opened_from_the_basic_one_has_nothing_selected() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(0));
    h.send(&verify(0, PIN));
    let n = h.open_assigned();
    assert!(!h.card.applet.is_selected_on(n));
    assert_eq!(h.sw(&get_chuid(n)), 0x6A82);
    assert_eq!(h.sw(&verify(n, PIN)), 0x6A81);
}

#[test]
fn a_channel_opened_from_another_takes_its_selection_but_not_its_security_status() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(1));
    h.send(&verify(1, PIN));
    assert_eq!(h.manage(ManageChannel::Open(5), cla(1)), 0x9000);
    assert!(h.card.applet.is_selected_on(5));
    assert_eq!(verified(&h), [1]);
    assert_eq!(h.sw(&get_chuid(5)), 0x9000);
    assert_eq!(h.sw(&sign(5, 0x9A)), 0x6982);
}

#[test]
fn each_channel_has_its_own_security_status_and_the_card_one_retry_counter() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    for n in [0, 1] {
        h.send(&select(n));
    }
    assert_eq!(h.sw(&verify(1, PIN)), 0x9000);
    assert_eq!(verified(&h), [1]);
    assert_eq!(h.sw(&sign(0, 0x9A)), 0x6982);
    assert_eq!(h.sw(&sign(1, 0x9A)), 0x9000);
    assert_eq!(h.sw(&verify(0, PIN)), 0x9000);
    // P1 `FF` ends the status of its own channel.
    let reset_status = Command::new(cla(0), 0x20, 0xFF, 0x80);
    assert_eq!(h.sw(&reset_status), 0x9000);
    assert_eq!(verified(&h), [1]);
    // A wrong PIN on one channel: the counter is the card's, the status the channel's.
    assert_eq!(h.sw(&verify(0, WRONG)), 0x63C2);
    assert_eq!(verified(&h), [1]);
    assert_eq!(h.sw(&Command::new(cla(0), 0x20, 0x00, 0x80)), 0x63C2);
    assert_eq!(h.sw(&Command::new(cla(1), 0x20, 0x00, 0x80)), 0x9000);
    assert_eq!(h.sw(&verify(0, WRONG)), 0x63C1);
    assert_eq!(h.sw(&verify(0, WRONG)), 0x63C0);
    assert_eq!(h.sw(&verify(0, PIN)), 0x6983);
    assert_eq!(
        h.sw(&sign(1, 0x9A)),
        0x9000,
        "the other channel stays verified"
    );
}

#[test]
fn a_closed_channel_forgets_its_selection_and_status() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(1));
    h.send(&verify(1, PIN));
    assert_eq!(h.manage(ManageChannel::CloseClaChannel, cla(1)), 0x9000);
    assert!(!h.card.applet.is_selected_on(1) && !h.card.applet.is_pin_verified_on(1));
    assert_eq!(h.manage(ManageChannel::Open(1), 0x00), 0x9000);
    assert!(!h.card.applet.is_selected_on(1) && !h.card.applet.is_pin_verified_on(1));
}

#[test]
fn a_card_reset_closes_every_channel() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(1));
    h.send(&verify(1, PIN));
    h.send(&select(0));
    h.card.applet.reset();
    h.channels.reset();
    assert_eq!(h.open_channels(), [0]);
    assert!(!h.card.applet.is_selected());
    h.send(&select(1));
    assert!(!h.card.applet.is_pin_verified_on(1));
}

/// SP 800-73-5 Part 1 §3.2.1: "PIN Always" wants VERIFY immediately before. Here, on the same channel.
#[test]
fn the_signature_key_takes_the_verify_of_its_own_channel() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    for n in [0, 1] {
        h.send(&select(n));
        h.send(&verify(n, PIN));
    }
    // Both verified; the last VERIFY was channel 1's.
    assert_eq!(h.sw(&sign(0, 0x9C)), 0x6982);
    h.send(&verify(1, PIN));
    assert_eq!(h.sw(&sign(1, 0x9C)), 0x9000);
    // A command on another channel comes between.
    h.send(&verify(0, PIN));
    h.send(&Command::new(cla(1), 0x20, 0x00, 0x80));
    assert_eq!(h.sw(&sign(0, 0x9C)), 0x6982);
}

#[test]
fn get_response_takes_the_channel_of_its_command() {
    let chuid = [0x5A; LONG];
    let mut h = Host::new(&chuid);
    h.send(&select(1));
    h.send(&select(0));
    // The host follows `61xx` on the channel of the command.
    let (data, sw) = h.send(&get_chuid(1));
    assert_eq!((data.len(), sw), (LONG + 4, 0x9000));
    assert_eq!(h.card.sent.last().unwrap()[..2], [0x01, 0xC0]);

    assert_eq!(
        h.raw(&[0x01, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 2, 0]),
        0x6100
    );
    assert_eq!(h.raw(&[0x00, 0xC0, 0, 0, 0]), 0x6985);
    assert_eq!(h.raw(&[0x41, 0xC0, 0, 0, 0]), 0x6881);
    assert_eq!(h.raw(&[0x01, 0xC0, 0, 0, 0]), 0x61C0);
    // Any other command, on any channel, drops the rest.
    assert_eq!(h.raw(&[0x00, 0x20, 0x00, 0x80]), 0x63C3);
    assert_eq!(h.raw(&[0x01, 0xC0, 0, 0, 0]), 0x6985);
}

/// The PIV profile of `apdu-exchange` can send `00 C0` whatever the command's class; off the basic channel
/// that is not "the same CLA" (ISO/IEC 7816-4:2005 §5.1.3) and this card gives nothing.
#[test]
fn a_get_response_with_a_fixed_class_00_gets_nothing_on_another_channel() {
    let chuid = [0x5A; LONG];
    let mut h = Host::new(&chuid);
    h.send(&select(1));
    let (mut tx, mut rx, mut out) = ([0; 300], [0; 300], [0; 1024]);
    let buffers = Buffers {
        command: &mut tx,
        response: &mut rx,
    };
    let policy = Policy::DEFAULT.with_get_response_cla(GetResponseCla::Fixed(0x00));
    let r = exchange(&mut h.card, &get_chuid(1), &policy, buffers, &mut out).unwrap();
    assert_eq!(r.status, StatusWord(0x6985));
}

#[test]
fn a_chain_belongs_to_its_channel() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(0));
    h.send(&select(1));
    let data = sign(0, 0x9E).data.to_vec();
    let (first, last) = data.split_at(10);
    let link = |cla: u8, part: &[u8]| {
        let mut c = vec![cla, 0x87, 0x11, 0x9E, u8::try_from(part.len()).unwrap()];
        c.extend_from_slice(part);
        c
    };
    // A chain on channel 1, whole.
    assert_eq!(h.raw(&link(0x11, first)), 0x9000);
    assert_eq!(h.raw(&link(0x01, last)), 0x9000);
    assert_eq!(h.card.applet.backend().calls, 1);
    // The last link on another channel is not part of the chain: it runs alone, on its own part only.
    assert_eq!(h.raw(&link(0x11, first)), 0x9000);
    assert_eq!(h.raw(&link(0x00, last)), 0x6A80);
    assert_eq!(h.raw(&link(0x01, last)), 0x6A80, "and the chain is gone");
    assert_eq!(h.card.applet.backend().calls, 1);
    // A whole command on another channel ends the chain and is run.
    assert_eq!(h.raw(&link(0x11, first)), 0x9000);
    assert_eq!(h.sw(&sign(0, 0x9E)), 0x9000);
    assert_eq!(h.card.applet.backend().calls, 2);
    assert_eq!(h.raw(&link(0x01, last)), 0x6A80);
}

#[test]
fn a_refused_manage_channel_leaves_the_channels() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    h.send(&select(0));
    assert_eq!((h.open_assigned(), h.open_assigned()), (1, 2));
    for (command, want) in [
        (&[0x00, 0x70, 0x00, 0x00][..], 0x6700),
        (&[0x00, 0x70, 0x00, 0x00, 0x02], 0x6C01),
        (&[0x00, 0x70, 0x00, 0x05, 0x01], 0x6700),
        (&[0x00, 0x70, 0x00, 0x05, 0x01, 0xAA], 0x6700),
        (&[0x10, 0x70, 0x00, 0x05], 0x6884),
        (&[0x0C, 0x70, 0x00, 0x05], 0x6882),
        (&[0x60, 0x70, 0x00, 0x05], 0x6882),
        (&[0x80, 0x70, 0x00, 0x05], 0x6E00),
        (&[0x00, 0x70, 0x40, 0x00], 0x6A86),
        (&[0x00, 0x70, 0x00, 0x14], 0x6A86),
        (&[0x00, 0x70, 0x00, 0x01], 0x6A86),
        (&[0x00, 0x70, 0x80, 0x00], 0x6A86),
        (&[0x02, 0x70, 0x80, 0x01], 0x6985),
    ] {
        assert_eq!(h.raw(command), want, "{command:02X?}");
        assert_eq!(h.open_channels(), [0, 1, 2], "{command:02X?}");
    }
    // Closing what is not open is a warning, and the host records it closed, as it was.
    assert_eq!(h.manage(ManageChannel::Close(9), 0x00), 0x6200);
    assert_eq!(h.open_channels(), [0, 1, 2]);
    assert!(h.card.applet.is_selected());
}

#[test]
fn a_buffer_too_small_for_the_number_opens_nothing() {
    let chuid = [0x5A; 8];
    let mut h = Host::new(&chuid);
    let mut out = [0; 2];
    let command = [0x00, 0x70, 0x00, 0x00, 0x01];
    assert!(h.card.applet.process(&command, &mut out).is_err());
    assert_eq!(h.open_channels(), [0]);
}

/// `with_pin` on an applet in use: what was opened and verified under the old PIN does not carry over.
#[test]
fn a_new_pin_closes_every_channel_and_ends_every_status() {
    let applet = PivApplet::new().with_pin(&PIN[..6], 3).unwrap();
    let mut card = Card {
        applet,
        sent: Vec::new(),
    };
    for n in [1, 0] {
        common::send(&mut card, &select(n));
        common::send(&mut card, &verify(n, PIN));
    }
    let applet = card.applet.with_pin(b"000000", 3).unwrap();
    assert!(!applet.is_channel_open(1) && !applet.is_pin_verified());
}

/// Response data still pending under the old PIN cannot be fetched under the new one.
#[test]
fn a_new_pin_leaves_nothing_to_fetch() {
    let chuid = [0x5A; 600];
    let mut applet = PivApplet::new()
        .with_pin(&PIN[..6], 3)
        .unwrap()
        .with_chuid(&chuid)
        .unwrap();
    let mut out = [0; 600];
    applet
        .process(
            &[&[0x00, 0xA4, 0x04, 0x00, 0x0B][..], &PIV_AID].concat(),
            &mut out,
        )
        .unwrap();
    let len = applet
        .process(
            &[
                0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00,
            ],
            &mut out,
        )
        .unwrap();
    assert_eq!(out[len - 2], 0x61);
    let mut applet = applet.with_pin(b"000000", 3).unwrap();
    let len = applet
        .process(&[0x00, 0xC0, 0x00, 0x00, 0x00], &mut out)
        .unwrap();
    assert_eq!(out[..len], [0x69, 0x85]);
}
