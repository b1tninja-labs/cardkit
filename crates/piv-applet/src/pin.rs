//! The PIV Card Application PIN: its reference data, retry counter and security status, as VERIFY uses them.

use apdu_core::{Command, Error, StatusWord, on_basic_channel};
use piv_model::{AuthRef, PIN_MAX_LEN, PinError, StatusWord as PivStatus, pad_pin};

use crate::applet::{PivApplet, refuse, word};
use crate::backend::KeyBackend;
use crate::store::ObjectStore;

/// The largest retry value a PIN can be configured with, 10.
///
/// SP 800-73-5 Part 2 §3.2.1.1 ("10 or less for both key references") and Part 1 §5.1, Table 4 ("10 or
/// lower").
pub const MAX_PIN_RETRIES: u8 = 10;

/// The P1 that asks VERIFY to set the security status of the key reference to FALSE.
///
/// SP 800-73-5 Part 2 §3.2.1.
const P1_RESET_STATUS: u8 = 0xFF;

/// Why a PIN was not accepted as the configuration of the applet.
///
/// SP 800-73-5 Part 2 §2.4.3 (the format) and §3.2.1.1 (the retry value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinConfigError {
    /// The PIN is not 6 to 8 decimal digits (SP 800-73-5 Part 2 §2.4.3).
    Reference(PinError),
    /// The retry value is 0 or above [`MAX_PIN_RETRIES`]; the payload is the value given.
    Retries(u8),
    /// The retries left are more than the retry value; the payload is the number left that was given.
    RetriesLeft(u8),
}

/// The reference data of key reference `80` and its reset retry value. No `Debug`: the reference data is a
/// secret.
///
/// SP 800-73-5 Part 2 §2.4.3 (the padded form), §3.2.1.1 (the reset retry value).
#[derive(Clone, Copy)]
pub(crate) struct Pin {
    reference: [u8; PIN_MAX_LEN],
    pub(crate) retries: u8,
}

impl Pin {
    pub(crate) const fn new(pin: &[u8], retries: u8) -> Result<Self, PinConfigError> {
        if retries == 0 || retries > MAX_PIN_RETRIES {
            return Err(PinConfigError::Retries(retries));
        }
        match pad_pin(pin) {
            Ok(reference) => Ok(Self { reference, retries }),
            Err(e) => Err(PinConfigError::Reference(e)),
        }
    }

    /// Compares all eight bytes whatever the first difference is.
    fn matches(&self, presented: &[u8]) -> bool {
        let difference = self
            .reference
            .iter()
            .zip(presented)
            .fold(0, |acc, (a, b)| acc | (a ^ b));
        presented.len() == PIN_MAX_LEN && difference == 0
    }
}

/// Whether `data` is a PIN as presented to the card: eight bytes, six to eight digits, then `FF` to the end.
///
/// SP 800-73-5 Part 2 §2.4.3.
fn is_presented_form(data: &[u8]) -> bool {
    let digits = data.iter().take_while(|b| b.is_ascii_digit()).count();
    pad_pin(&data[..digits]).is_ok_and(|padded| padded.as_slice() == data)
}

impl<B: KeyBackend, S: ObjectStore> PivApplet<'_, B, S> {
    /// Sets the status of the PIN on the channel of the command; the retry counter is the card's.
    fn set_pin_verified(&mut self, verified: bool) {
        if let Some(security) = self.state.security_mut() {
            security.pin_verified = verified;
        }
    }

    /// VERIFY, SP 800-73-5 Part 2 §3.2.1 and §3.2.1.1.
    pub(crate) fn verify(&mut self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        if on_basic_channel(cmd.cla) != piv_model::header::CLA_PLAIN {
            // Part 2 §3, Table 2, footnote 2: VERIFY has to chain only if the application supports OCC, and
            // this one does not. ISO/IEC 7816-4:2005 §5.1.1.1: `68 84`.
            return refuse(word::CHAINING_NOT_SUPPORTED, out);
        }
        if !self.state.context().selected {
            // No source read gives a word for this; `6A 81` is in the VERIFY table.
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        if cmd.p1 != 0x00 && cmd.p1 != P1_RESET_STATUS {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        // Part 2 §3.2.1: without the Discovery Object, `80` is the only key reference that can be verified,
        // and any other gets `6A 88`. An applet configured with no PIN has no reference data for `80` either.
        let Some(pin) = self.pin.filter(|_| cmd.p2 == AuthRef::PIN.value()) else {
            return refuse(StatusWord(PivStatus::REFERENCED_DATA_NOT_FOUND.0), out);
        };
        if cmd.p1 == P1_RESET_STATUS {
            if !cmd.data.is_empty() {
                // §3.2.1 defines P1 `FF` only with the data field absent.
                return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
            }
            self.set_pin_verified(false);
            return refuse(StatusWord::SUCCESS, out);
        }
        if cmd.data.is_empty() {
            // §3.2.1: the query. It changes nothing.
            let status = if self.state.context().security.pin_verified {
                StatusWord::SUCCESS
            } else {
                retries_word(self.state.retries_left)
            };
            return refuse(status, out);
        }
        if self.state.retries_left == 0 {
            // §3.2.1: blocked; the comparison is not made.
            return refuse(StatusWord(PivStatus::AUTHENTICATION_METHOD_BLOCKED.0), out);
        }
        if !is_presented_form(cmd.data) {
            // §3.2.1.1 allows `6A 80` (nothing changes) or `63 CX` (a retry is spent); this is the first, and
            // footnote 8 recommends not comparing.
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        }
        if pin.matches(cmd.data) {
            self.set_pin_verified(true);
            self.state.fresh = Some(self.state.channel);
            self.state.retries_left = pin.retries;
            return refuse(StatusWord::SUCCESS, out);
        }
        self.set_pin_verified(false);
        self.state.retries_left -= 1;
        refuse(retries_word(self.state.retries_left), out)
    }
}

/// `63 CX` for `left` further retries. SP 800-73-5 Part 1 §5.6, Table 7.
fn retries_word(left: u8) -> StatusWord {
    StatusWord(PivStatus::retries_left_word(left).0)
}
