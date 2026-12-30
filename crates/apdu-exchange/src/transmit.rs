//! The transport trait.

use crate::Capabilities;

/// A transport that carries one command APDU and returns one response APDU.
///
/// An implementation wraps PC/SC `SCardTransmit`, a CCID `PC_to_RDR_XfrBlock` exchange, a test
/// script, and so on. It moves bytes: it does not chain, does not send GET RESPONSE and does not
/// look at the status word. [`exchange`](crate::exchange) does that.
///
/// Source: CCID 1.1 §6.1.4 and §7.3 (one `PC_to_RDR_XfrBlock` carries one command APDU and the
/// matching `RDR_to_PC_DataBlock` one response APDU at the APDU levels); PC/SC Part 3 §4.3.2.1
/// (the reader handler's exchange takes one command and returns the reply with `SW1-SW2`).
pub trait Transmit {
    /// The transport's own error. [`exchange`](crate::exchange) returns it unchanged inside
    /// [`Error::Transport`](crate::Error::Transport).
    type Error;

    /// The limits and the resolution level of this transport.
    ///
    /// Called once per [`exchange`](crate::exchange).
    fn capabilities(&self) -> Capabilities;

    /// Sends one encoded command APDU and writes the response APDU (data, `SW1`, `SW2`) into
    /// `response`, returning the number of bytes written.
    ///
    /// `response` is never longer than [`Capabilities::max_response`]. An implementation must
    /// return at most `response.len()`; a larger count is reported as
    /// [`Error::TransportLength`](crate::Error::TransportLength).
    ///
    /// # Errors
    ///
    /// Whatever the transport reports; it is passed through untouched.
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error>;
}
