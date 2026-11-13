//! A scripted transport for the integration tests.
//!
//! The mock replays a list of `(expected command bytes, canned reply)` steps and PANICS if the
//! command it receives differs from the expected bytes, if the exchange sends a command the script
//! does not have, or (through [`Mock::done`]) if the exchange stopped before the script ended. So a
//! test asserts the exact wire traffic, not only the result.

#![allow(dead_code)] // each test binary uses a different subset

use apdu_core::Command;
use apdu_exchange::{Buffers, Capabilities, Error, Policy, Transmit, exchange};

/// The transport error the mock injects; the value identifies which injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockError(pub u8);

/// What the scripted card answers.
pub enum Reply {
    /// These response APDU bytes.
    Bytes(Vec<u8>),
    /// The transport fails.
    Fail(MockError),
    /// The transport claims this many bytes were received, whatever the buffer holds.
    Claim(usize),
}

pub struct Mock {
    caps: Capabilities,
    steps: Vec<(Vec<u8>, Reply)>,
    next: usize,
}

impl Mock {
    pub fn new(caps: Capabilities, steps: Vec<(Vec<u8>, Reply)>) -> Self {
        Self {
            caps,
            steps,
            next: 0,
        }
    }

    /// Asserts that every scripted command was sent.
    pub fn done(&self) {
        assert_eq!(
            self.next,
            self.steps.len(),
            "the exchange stopped after {} of {} scripted commands",
            self.next,
            self.steps.len()
        );
    }
}

impl Transmit for Mock {
    type Error = MockError;

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, MockError> {
        let Some((expected, reply)) = self.steps.get(self.next) else {
            panic!("unexpected command #{}: {}", self.next, hex_string(command));
        };
        assert_eq!(
            command,
            expected.as_slice(),
            "command #{} differs\n  sent:     {}\n  expected: {}",
            self.next,
            hex_string(command),
            hex_string(expected)
        );
        self.next += 1;
        match reply {
            Reply::Bytes(bytes) => {
                response[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
            Reply::Fail(e) => Err(*e),
            Reply::Claim(n) => Ok(*n),
        }
    }
}

pub fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses `"00 C0 00 00 08"`.
pub fn h(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect()
}

/// Concatenates byte strings.
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `n` bytes whose value at index i is i mod 251, so a dropped, repeated or reordered byte shows.
pub fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

pub fn ok(bytes: Vec<u8>) -> Reply {
    Reply::Bytes(bytes)
}

pub type Outcome = Result<(Vec<u8>, u16), Error<MockError>>;

/// Runs one exchange with large scratch buffers and an output buffer of `out_len` bytes, then
/// checks the whole script was consumed. Returns the data and the status word.
pub fn run(mock: &mut Mock, command: &Command<'_>, policy: &Policy, out_len: usize) -> Outcome {
    let mut tx = vec![0u8; 70_000];
    let mut rx = vec![0u8; 70_000];
    let mut out = vec![0u8; out_len];
    let result = exchange(
        mock,
        command,
        policy,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .map(|r| (r.data.to_vec(), u16::from(r.status)));
    mock.done();
    result
}
