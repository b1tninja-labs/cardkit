//! An [`apdu_exchange::Transmit`] over PC/SC.
//!
//! This is the one crate in the workspace that does I/O and links a system library: `WinSCard` on
//! Windows, the PCSC framework on macOS, `libpcsclite` elsewhere. It needs `std`.
//!
//! It only carries bytes: one `SCardTransmit` for each [`apdu_exchange::Transmit::transmit`] call.
//! [`apdu_exchange::exchange`] does the chaining, GET RESPONSE and the retry after `6Cxx`.
//!
//! ```no_run
//! use pcsc_transport::{PcscTransport, list_readers};
//!
//! # fn main() -> Result<(), pcsc_transport::pcsc::Error> {
//! let readers = list_readers()?;
//! let mut card = PcscTransport::connect(&readers[0])?;
//! // Hold the card so no other application sends a command between ours.
//! let transaction = card.transaction()?;
//! // `&mut transaction` is now a `Transmit` for `apdu_exchange::exchange`.
//! # drop(transaction);
//! # Ok(())
//! # }
//! ```

mod transport;

pub use pcsc;
pub use transport::{CAPABILITIES, PcscTransaction, PcscTransport, list_readers};
