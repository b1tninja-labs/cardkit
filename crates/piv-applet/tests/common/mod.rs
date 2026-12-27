//! Shared by the test files: the in-memory card and the command builders.

// Each test file uses a part of this module.
#![allow(dead_code)]

pub mod admin;

use apdu_core::{Command, StatusWord};
use apdu_exchange::{Buffers, Capabilities, Policy, Transmit, exchange};
use piv_applet::{KeyBackend, NoKeys, NoStore, ObjectStore, PivApplet};

pub const CHUID_TAG_LIST: [u8; 5] = [0x5C, 0x03, 0x5F, 0xC1, 0x02];

/// An in-memory card: the host's bytes go straight into the applet, and every APDU is recorded.
pub struct Card<'a, B: KeyBackend = NoKeys, S: ObjectStore = NoStore> {
    pub applet: PivApplet<'a, B, S>,
    pub sent: Vec<Vec<u8>>,
}

impl<B: KeyBackend, S: ObjectStore> Transmit for Card<'_, B, S> {
    type Error = apdu_core::Error;

    fn capabilities(&self) -> Capabilities {
        Capabilities::SHORT_APDU
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        self.sent.push(command.to_vec());
        self.applet.process(command, response)
    }
}

/// Sends `cmd` and returns the data and the status word.
pub fn send<B: KeyBackend, S: ObjectStore>(
    card: &mut Card<'_, B, S>,
    cmd: &Command<'_>,
) -> (Vec<u8>, StatusWord) {
    let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], vec![0u8; 70_000]);
    let r = exchange(
        card,
        cmd,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .expect("the in-memory transport does not fail");
    (r.data.to_vec(), r.status)
}

pub fn select(aid: &[u8]) -> Command<'_> {
    Command::new(0x00, 0xA4, 0x04, 0x00)
        .with_data(aid)
        .with_le(256)
}

pub fn get_data(tag_list: &[u8]) -> Command<'_> {
    Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(tag_list)
        .with_le(256)
}
