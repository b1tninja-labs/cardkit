//! Exhaustive comparison over small limits: `exchange` refuses a command only when no split could
//! send it. The oracle below states, from the APDU length encodings, what can be sent; the
//! transport records the wire traffic, which is then checked to carry the command.

use std::ops::RangeInclusive;

use apdu_core::{Command, Form};
use apdu_exchange::{Buffers, Capabilities, Oversize, Policy, Transmit, exchange};

struct Recorder {
    caps: Capabilities,
    sent: Vec<Vec<u8>>,
}

impl Transmit for Recorder {
    type Error = ();

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, ()> {
        self.sent.push(command.to_vec());
        response[..2].copy_from_slice(&[0x90, 0x00]);
        Ok(2)
    }
}

/// Whether one APDU with `data` bytes and `le` fits `caps`, in either form it takes.
fn fits(caps: Capabilities, data: usize, le: Option<u32>) -> bool {
    let has_le = usize::from(le.is_some());
    let le = le.unwrap_or(0);
    let short =
        data <= 255 && le <= 256 && 4 + usize::from(data > 0) + data + has_le <= caps.max_command;
    let body = match data {
        0 => 3 * has_le,
        n => 3 + n + 2 * has_le,
    };
    let extended = caps.extended && data <= 65_535 && le <= 65_536 && 4 + body <= caps.max_command;
    short || extended
}

/// Whether some way of sending the command exists: one APDU; a chain, whose non-final commands
/// carry at least one byte and no Le and whose last carries at least one byte and the Le; or
/// ENVELOPE, whose segments carry at least one byte and whose last carries the Le, and with an Le at least two
/// bytes, so that none need end before it.
fn sendable(caps: Capabilities, oversize: Oversize, data: usize, le: Option<u32>) -> bool {
    let split = match oversize {
        Oversize::Chain => data >= 2,
        // 8 bytes: header, Lc, two bytes of the string and the room kept for an Le.
        Oversize::Envelope => data >= 1 && (le.is_none() || caps.max_command >= 8),
    };
    fits(caps, data, le) || (split && fits(caps, 1, None) && fits(caps, 1, le))
}

fn check(caps: Capabilities, policy: &Policy, data: &[u8], le: Option<u32>) {
    let mut command = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(data);
    command.le = le;
    let mut card = Recorder {
        caps,
        sent: Vec::new(),
    };
    let mut tx = [0u8; 600];
    let mut rx = [0u8; 16];
    let mut out = [0u8; 16];
    let result = exchange(
        &mut card,
        &command,
        policy,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    );
    let what = format!(
        "max_command {} extended {} data {} le {le:?} chunk {} {:?}",
        caps.max_command,
        caps.extended,
        data.len(),
        policy.chain_chunk_len,
        policy.oversize
    );
    let expected = sendable(caps, policy.oversize, data.len(), le);
    assert_eq!(result.is_ok(), expected, "{what}: {result:?}");
    if !expected {
        assert!(card.sent.is_empty(), "{what}: sent before refusing");
        return;
    }
    let parsed: Vec<(Command<'_>, Form)> = card
        .sent
        .iter()
        .map(|apdu| {
            assert!(apdu.len() <= caps.max_command, "{what}: APDU too long");
            Command::parse(apdu).unwrap()
        })
        .collect();
    let (last, before) = parsed.split_last().unwrap();
    assert_eq!(last.0.le, le, "{what}");
    assert!(before.iter().all(|(c, _)| c.le.is_none()), "{what}");
    let carried: Vec<u8> = parsed.iter().flat_map(|(c, _)| c.data).copied().collect();
    if parsed.len() > 1 && policy.oversize == Oversize::Envelope || last.0.ins == 0xC2 {
        let mut whole = [0u8; 600];
        let n = command.encode_into(Form::Extended, &mut whole).unwrap();
        assert_eq!(carried, whole[..n], "{what}");
    } else {
        assert_eq!(carried, data, "{what}");
        assert!(before.iter().all(|(c, _)| c.cla == 0x10), "{what}");
        assert_eq!(last.0.cla, 0x00, "{what}");
        assert!(
            before
                .iter()
                .all(|(c, _)| c.data.len() <= policy.chain_chunk_len),
            "{what}"
        );
    }
}

fn sweep(limits: RangeInclusive<usize>, lengths: &RangeInclusive<usize>) {
    let data: Vec<u8> = (0..=300u32).map(|i| i.to_le_bytes()[0]).collect();
    let les = [
        None,
        Some(1),
        Some(256),
        Some(257),
        Some(65_536),
        Some(65_537),
    ];
    for max_command in limits {
        for len in lengths.clone() {
            for le in les {
                for extended in [false, true] {
                    let caps = Capabilities::SHORT_APDU
                        .with_max_command(max_command)
                        .with_extended(extended);
                    for chunk in [1, 2, 255, 300] {
                        for oversize in [Oversize::Chain, Oversize::Envelope] {
                            let policy = Policy::DEFAULT
                                .with_chain_chunk_len(chunk)
                                .with_oversize(oversize);
                            check(caps, &policy, &data[..len], le);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn small_limits_refuse_nothing_a_split_could_send() {
    sweep(0..=24, &(0..=30));
}

#[test]
fn limits_around_the_short_maximum_refuse_nothing_a_split_could_send() {
    sweep(258..=268, &(250..=265));
}
