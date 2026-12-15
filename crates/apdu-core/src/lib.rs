//! APDU framing for smart-card commands: no I/O, no dependencies, no allocation.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 2 §x` is NIST SP 800-73-5 Part 2 (July 2024), read from a local copy of the standard.
//! * `CCID 1.1 §x` is the USB *Smart Card CCID Specification* Rev 1.1, read from a local copy of the standard.
//! * `ISO/IEC 7816-4:2005 §x` and `ISO/IEC 7816-3:2006 §x` are read in a local copy of the ISO
//!   collection. Later editions of 7816-4 exist and which is current is not recorded here; a rule
//!   whose answer may differ in a later edition says so.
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
//! * [`t1`] is the T=1 block framing of ISO/IEC 7816-3:2006 §11: [`t1::Block`], the classified
//!   protocol control byte [`t1::Pcb`], the LRC, and the protocol parameters [`t1::Params`] read from
//!   an [`Atr`]. It is bytes in and bytes out; the state machine is in `apdu-exchange`.
//! * [`Atr`] parses the structure of an Answer-to-Reset (ISO/IEC 7816-3:2006 §8): interface bytes, offered
//!   protocols, historical bytes and the check byte.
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

mod atr;
mod chain;
mod command;
mod error;
mod get_response;
mod response;
mod status;
pub mod t1;

pub use atr::{
    Atr, AtrError, Classes, ClockStop, Group, MAX_ATR_LEN, ProtocolSet, SpecificMode, TS_DIRECT,
    TS_INVERSE,
};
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
