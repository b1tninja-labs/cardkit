//! [`Transmit`] over the system PC/SC service, behind the `pcsc` feature. It needs `std` and does
//! I/O. Readers, connections, transactions and keypad PIN entry are those of the `pcsckit` crate; this
//! module adds only the trait. The common types are re-exported here, and the whole crate as
//! [`pcsckit`].
//!
//! One [`Transmit::transmit`] is one `SCardTransmit`. [`exchange`](crate::exchange()) does the
//! chaining, GET RESPONSE and the retry after `6Cxx`.
//!
//! ```no_run
//! use apdu_exchange::pcsc::{Card, list_readers};
//!
//! # fn main() -> Result<(), apdu_exchange::pcsc::Error> {
//! let readers = list_readers()?;
//! let mut card = Card::connect(&readers[0])?;
//! // Hold the card so no other application sends a command between ours.
//! let transaction = card.transaction()?;
//! // `&mut transaction` is now a `Transmit` for `apdu_exchange::exchange`.
//! # drop(transaction);
//! # Ok(())
//! # }
//! ```

pub use pcsckit;
pub use pcsckit::{
    Card, Disposition, Error, PinEntry, Protocols, ShareMode, Transaction, list_readers,
};

use crate::{Capabilities, Transmit};

/// What a connection reports to `apdu-exchange`: short APDUs, and the host resolves `61xx` and
/// `6Cxx`.
///
/// Source: PC/SC Part 3 §3.1.2.1.2: a reader subsystem is only required to process the ACK
/// procedure byte and returns the card's other response bytes to the application, so a `61xx` or
/// `6Cxx` can arrive here. One already resolved arrives as `9000`, and nothing more is sent.
/// Extended length is off: under T=0 only short Lc and Le are supported (§4.3.2.1). PC/SC Part 10 §2.6.14
/// lets a reader state the largest APDU data it and its driver take, which says nothing of the card and
/// is not read here.
pub const CAPABILITIES: Capabilities = Capabilities::SHORT_APDU;

impl Transmit for Card {
    type Error = Error;

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        Card::transmit(self, command, response)
    }
}

impl Transmit for Transaction<'_> {
    type Error = Error;

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        Transaction::transmit(self, command, response)
    }
}
