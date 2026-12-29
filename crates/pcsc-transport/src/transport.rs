//! Readers, connections and transactions.
//!
//! The behaviour relied on is that of the PC/SC Workgroup Interoperability Specification: Part 5
//! §3.2.5.2 (`Connect`, `Disconnect`, `BeginTransaction`, `EndTransaction`, `Transmit`) and Part 3
//! §3.1.2.1 (what a reader subsystem does with an APDU). The calls are the platform's `SCard*`
//! functions, through the `pcsc` crate.

use std::ffi::{CStr, CString};

use apdu_exchange::{Capabilities, Transmit};
use pcsc::{Card, Context, Disposition, Protocols, Scope, ShareMode, Transaction};

/// What a PC/SC connection reports to `apdu-exchange` unless told otherwise: short APDUs, and the
/// host resolves `61xx` and `6Cxx`.
///
/// Source: PC/SC Part 3 §3.1.2.1.2: a reader subsystem is only required to process the ACK
/// procedure byte and returns the card's other response bytes to the application, so a `61xx` or
/// `6Cxx` can arrive here. One that was already resolved arrives as `9000`, and nothing more is
/// sent. The same section does not require direct case 4 support under T=0; whether a given driver
/// lacks it has not been observed. Extended length is off because PC/SC does not say whether the
/// reader and card take it: see [`PcscTransport::with_capabilities`].
pub const CAPABILITIES: Capabilities = Capabilities::SHORT_APDU;

/// The names of the readers the PC/SC service knows, empty when there are none.
///
/// The names are the service's own bytes, so each can be passed back to
/// [`PcscTransport::connect`]; use `CStr::to_string_lossy` to show one.
///
/// # Errors
///
/// The service's error, for example when it is not running.
pub fn list_readers() -> Result<Vec<CString>, pcsc::Error> {
    Context::establish(Scope::User)?.list_readers_owned()
}

/// A connection to the card in one reader, as a [`Transmit`].
///
/// Dropping it disconnects and **resets the card**, which ends any verified-PIN state on it. Use
/// [`disconnect`](Self::disconnect) to choose otherwise.
pub struct PcscTransport {
    card: Card,
    capabilities: Capabilities,
}

impl PcscTransport {
    /// Connects to the card in `reader`, shared with other applications, under T=0 or T=1.
    ///
    /// # Errors
    ///
    /// The service's error: no such reader, no card in it, or another application holding it
    /// exclusively.
    pub fn connect(reader: &CStr) -> Result<Self, pcsc::Error> {
        Self::connect_with(reader, ShareMode::Shared, Protocols::ANY)
    }

    /// Connects with a chosen share mode and set of acceptable protocols.
    ///
    /// Source: PC/SC Part 5 §3.2.5.2, `Connect`.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    pub fn connect_with(
        reader: &CStr,
        share_mode: ShareMode,
        protocols: Protocols,
    ) -> Result<Self, pcsc::Error> {
        let context = Context::establish(Scope::User)?;
        Ok(Self::from_card(
            context.connect(reader, share_mode, protocols)?,
        ))
    }

    /// Wraps a card handle the caller connected.
    #[must_use]
    pub fn from_card(card: Card) -> Self {
        Self {
            card,
            capabilities: CAPABILITIES,
        }
    }

    /// The same connection reporting other capabilities, for example
    /// [`Capabilities::EXTENDED_APDU`] for a reader and card known to take extended length.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// The card's Answer-to-Reset.
    ///
    /// # Errors
    ///
    /// The service's error, for example when the card was removed or reset.
    pub fn atr(&self) -> Result<Vec<u8>, pcsc::Error> {
        Ok(self.card.status2_owned()?.atr().to_vec())
    }

    /// Starts a transaction: until the returned value is dropped, other applications cannot use
    /// the card. Take one around any commands that depend on each other (SELECT and what follows,
    /// VERIFY and the operation it unlocks, a chain, GET RESPONSE).
    ///
    /// The call blocks while another application holds a transaction. Dropping the result ends
    /// the transaction and leaves the card as it is.
    ///
    /// Source: PC/SC Part 5 §3.2.5.2, `BeginTransaction` and `EndTransaction`.
    ///
    /// # Errors
    ///
    /// The service's error, for example [`pcsc::Error::ResetCard`] after another application reset
    /// the card.
    pub fn transaction(&mut self) -> Result<PcscTransaction<'_>, pcsc::Error> {
        Ok(PcscTransaction {
            capabilities: self.capabilities,
            transaction: self.card.transaction()?,
        })
    }

    /// Disconnects, leaving the card as `disposition` says.
    ///
    /// Source: PC/SC Part 5 §3.2.5.2, `Disconnect`.
    ///
    /// # Errors
    ///
    /// The service's error. The handle is then dropped, which tries again with a reset.
    pub fn disconnect(self, disposition: Disposition) -> Result<(), pcsc::Error> {
        self.card
            .disconnect(disposition)
            .map_err(|(_, error)| error)
    }

    /// The card handle, for the calls this type does not wrap (reconnect, control, attributes).
    pub fn card_mut(&mut self) -> &mut Card {
        &mut self.card
    }
}

impl Transmit for PcscTransport {
    type Error = pcsc::Error;

    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, pcsc::Error> {
        // The returned slice is the front of `response`.
        Ok(self.card.transmit(command, response)?.len())
    }
}

/// A [`PcscTransport`] held in a transaction.
pub struct PcscTransaction<'a> {
    transaction: Transaction<'a>,
    capabilities: Capabilities,
}

impl PcscTransaction<'_> {
    /// Ends the transaction, doing to the card what `disposition` says.
    ///
    /// Source: PC/SC Part 5 §3.2.5.2, `EndTransaction`.
    ///
    /// # Errors
    ///
    /// The service's error. The transaction is then dropped, which tries to end it again.
    pub fn end(self, disposition: Disposition) -> Result<(), pcsc::Error> {
        self.transaction
            .end(disposition)
            .map_err(|(_, error)| error)
    }
}

impl Transmit for PcscTransaction<'_> {
    type Error = pcsc::Error;

    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, pcsc::Error> {
        Ok(self.transaction.transmit(command, response)?.len())
    }
}
