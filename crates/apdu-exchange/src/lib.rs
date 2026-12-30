//! Transport-neutral APDU exchange: no I/O and no allocation unless the `pcsc` feature is on; `unsafe`
//! forbidden.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 2 §x` is NIST SP 800-73-5 Part 2 (July 2024), read from a local copy of the standard.
//! * `CCID 1.1 §x` is the USB *Smart Card CCID Specification* Rev 1.1, read from a local copy of the standard.
//! * `ISO/IEC 7816-4:2005 §x` and `ISO/IEC 7816-3:2006 §x` are read in the `primarysource` ISO
//!   collection (later editions of 7816-4 exist and the current one is not recorded).
//! * `PC/SC Part n §x` is the PC/SC Workgroup Interoperability Specification, read in the
//!   `primarysource` `pcsc` collection.
//!
//! # Layout
//!
//! * [`Transmit`] is the one-shot transport: one encoded command APDU in, one response APDU out.
//!   [`Capabilities`] is what the transport reports about its limits and about who resolves
//!   `61xx` and `6Cxx`.
//! * [`exchange`] sends a [`Command`](apdu_core::Command) and returns the complete response:
//!   it chains data that does not fit one APDU, follows `61xx` with GET RESPONSE and resends once
//!   after `6Cxx`, all under a [`Policy`] and into caller-supplied [`Buffers`]. A command too
//!   large for one APDU is split by command chaining or, if the policy says so, by ENVELOPE.
//! * [`LogicalChannels`] is an opt-in record of the open logical channels, and [`exchange_tracked`] is [`exchange`]
//!   refusing a command on a channel that is not open and, for a record made from the card's statements, an
//!   opening the card does not state it takes ([`OpenRefused`]). [`exchange`] itself keeps no such record.
//! * [`t1`] is a sans-IO T=1 engine for the interface-device side (chaining, IFSC and IFSD, waiting time
//!   extension, error recovery) over the block framing of `apdu_core::t1`. It sits below [`Transmit`], is
//!   not called by [`exchange`]; this crate does not wire it to a reader (`ccid-usb`'s `T1Reader` does).
//! * [`t0`] is a sans-IO T=0 engine for the interface-device side: the five-byte header, the procedure bytes
//!   (NULL, `SW1`, ACK) and the data transfer of one command TPDU, and the mapping of a short command APDU onto the
//!   header. It leaves `61xx` and `6Cxx` to [`exchange`], sits below [`Transmit`]; `ccid-usb` reaches it through [`t0_driver`].
//! * [`t0_driver`] carries one command APDU over the T=0 engine: cases 1, 2S, 3S, 4S and the extended cases by
//!   ENVELOPE (ISO/IEC 7816-3:2006 §12.2), with GET RESPONSE and the `6Cxx` re-issue. It is sans-IO too, sits below
//!   [`Transmit`]; this crate does not wire it to a reader (`ccid-usb`'s `T0Reader` does).
//! * [`t0_card`] is the card side of T=0: it reads command TPDUs character by character, hands the caller a command
//!   APDU and maps the response APDU onto `61xx`, GET RESPONSE and `6Cxx` (ISO/IEC 7816-3:2006 §12.2), sans-IO like
//!   [`t1_card`].
//! * [`pps`] is the sans-IO PPS exchange of the interface device (ISO/IEC 7816-3:2006 §9), and [`reset`] what
//!   the standard says about a warm reset (§6.2.3).
//! * [`pps_card`] is the card side of the PPS exchange: it judges a request against what the card's Answer-to-Reset
//!   offered and produces the response (ISO/IEC 7816-3:2006 §9), sans-IO.
//! * [`card_session`] is the card's whole side of an activation over those three: reset, Answer-to-Reset, PPS or
//!   the first protocol character, T=0 or T=1, and when to change speed (ISO/IEC 7816-3:2006 §6 to §11).
//! * [`Error`] separates a transport failure, an encoding failure, a full output buffer and each
//!   bound.
//!
//! ```
//! use apdu_core::Command;
//! use apdu_exchange::{Buffers, Capabilities, Policy, Transmit, exchange};
//!
//! /// A card that answers every command with `01 02 90 00`.
//! struct Echo;
//! impl Transmit for Echo {
//!     type Error = core::convert::Infallible;
//!     fn capabilities(&self) -> Capabilities {
//!         Capabilities::SHORT_APDU
//!     }
//!     fn transmit(&mut self, _command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
//!         response[..4].copy_from_slice(&[1, 2, 0x90, 0x00]);
//!         Ok(4)
//!     }
//! }
//!
//! let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 16]);
//! let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_le(256);
//! let reply = exchange(
//!     &mut Echo,
//!     &cmd,
//!     &Policy::DEFAULT,
//!     Buffers {
//!         command: &mut tx,
//!         response: &mut rx,
//!     },
//!     &mut out,
//! )
//! .unwrap();
//! assert_eq!(reply.data, [1, 2]);
//! assert!(reply.status.is_success());
//! ```

#![no_std]

mod capabilities;
pub mod card_session;
mod channels;
mod error;
mod exchange;
mod policy;
pub mod pps;
pub mod pps_card;
pub mod reset;
pub mod t0;
pub mod t0_card;
pub mod t0_driver;
pub mod t1;
pub mod t1_card;
pub mod timing;
mod transmit;

/// The system PC/SC service as a transport.
#[cfg(feature = "pcsc")]
pub mod pcsc;
#[cfg(feature = "pcsc")]
extern crate std;

pub use capabilities::Capabilities;
pub use channels::{ChannelNotOpen, LogicalChannels, OpenRefused, exchange_tracked};
pub use error::Error;
pub use exchange::{Buffers, exchange};
pub use policy::{
    Chaining, DEFAULT_CHAIN_CHUNK_LEN, DEFAULT_MAX_GET_RESPONSE, GetResponseCla, Oversize, Policy,
    WrongLe,
};
pub use transmit::Transmit;
