//! APDU framing for smart-card commands: no I/O, no dependencies, no allocation.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 2 §x` is NIST SP 800-73-5 Part 2 (July 2024), read from the corpus.
//! * `CCID 1.1 §x` is the USB *Smart Card CCID Specification* Rev 1.1, read from the corpus.
//! * `ISO/IEC 7816-4 clause x (not in corpus)` marks a rule whose only source is a standard that
//!   was NOT available when this crate was written. Those rules are written from the author's
//!   knowledge of the standard, not from the text, and the roadmap lists them as `[unread]`.
//!
//! # Layout
//!
//! * [`Command`] is a command APDU: it encodes into a caller-supplied buffer in the short or the
//!   extended [`Form`] and parses back with the ISO length-decoding rule.
//! * [`Response`] splits a response APDU into data and a [`StatusWord`].
//! * [`StatusWord`] and [`StatusClass`] give the generic ISO classification of SW1 SW2. No PIV
//!   meaning lives here.
//! * [`set_chaining`], [`clear_chaining`], [`is_chaining`] and [`Fragmenter`] implement command
//!   chaining on the CLA byte.
//! * [`get_response`] and [`get_response_for`] build the GET RESPONSE command.
//!
//! ```
//! use apdu_core::{Command, Form, Fragmenter};
//!
//! let data = [0u8; 300];
//! let cmd = Command::new(0x00, 0x87, 0x07, 0x9A).with_data(&data).with_le(256);
//! let mut out = [0u8; 300];
//! let mut sizes = [0usize; 2];
//! for (i, part) in Fragmenter::new(cmd).enumerate() {
//!     sizes[i] = part.encode_into(Form::Short, &mut out).unwrap();
//! }
//! // CLA 10 + 255 data, then CLA 00 + 45 data + Le 00
//! assert_eq!(sizes, [5 + 255, 5 + 45 + 1]);
//! ```
//!
//! The crate does not transmit anything and does not follow `61xx` or `6Cxx`: acting on a status
//! word is the job of the exchange layer above.

#![no_std]

mod chain;
mod command;
mod error;
mod get_response;
mod response;
mod status;

pub use chain::{
    CHAINING_BIT, DEFAULT_CHUNK_LEN, Fragmenter, MAX_CHUNK_LEN, clear_chaining, is_chaining,
    set_chaining,
};
pub use command::{
    Command, EXTENDED_MAX_LC, EXTENDED_MAX_LE, Form, HEADER_LEN, SHORT_MAX_LC, SHORT_MAX_LE,
};
pub use error::Error;
pub use get_response::{GET_RESPONSE_INS, get_response, get_response_for};
pub use response::Response;
pub use status::{StatusClass, StatusWord};
