//! The PIV Card Application PIN and the PIN Unblocking Key: their reference data and retry counters, VERIFY of
//! the PIN, CHANGE REFERENCE DATA and RESET RETRY COUNTER.

use apdu_core::{Command, Error, StatusWord, on_basic_channel};
use piv_model::{
    AuthRef, PIN_MAX_LEN, PIN_MIN_LEN, PIN_PAD_BYTE, PUK_LEN, PinError, StatusWord as PivStatus,
    header, pad_pin,
};

use crate::applet::{PivApplet, refuse, word};
use crate::backend::KeyBackend;
use crate::store::ObjectStore;

/// The largest retry value a PIN can be configured with, 10.
///
/// SP 800-73-5 Part 2 §3.2.1.1 ("10 or less for both key references") and Part 1 §5.1, Table 4 ("10 or
/// lower").
pub const MAX_PIN_RETRIES: u8 = 10;

/// The largest retry value this applet accepts for the PUK, 15: the most that the `X` of `63 CX` can state. The
/// standard leaves the number to the issuer.
///
/// SP 800-73-5 Part 2 §3.2.3 ("issuer-dependent"); Part 1 §5.1, Table 4 ("Issuer Specific") and §5.6, Table 7
/// (`63 CX`).
pub const MAX_PUK_RETRIES: u8 = 15;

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

/// Why a PUK was not accepted as the configuration of the applet. Its length is in the type of the argument.
///
/// SP 800-73-5 Part 2 §2.4.3 (8 bytes), §3.2.3 (the retry counter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PukConfigError {
    /// The retry value is 0 or above [`MAX_PUK_RETRIES`]; the payload is the value given.
    Retries(u8),
    /// The retries left are more than the retry value; the payload is the number left that was given.
    RetriesLeft(u8),
}

/// The reference data of key reference `80` and its reset retry value. No `Debug`: the reference data is a
/// secret. Not `Copy`, so that no copy of it is made by accident.
///
/// SP 800-73-5 Part 2 §2.4.3 (the padded form), §3.2.1.1 (the reset retry value).
#[derive(Clone)]
pub(crate) struct Pin {
    reference: [u8; PIN_MAX_LEN],
    pub(crate) retries: u8,
}

/// The reference data of key reference `81`, the PIN Unblocking Key, and its reset retry value. No `Debug`, not
/// `Copy`, as [`Pin`].
///
/// SP 800-73-5 Part 2 §2.4.3 ("8 bytes in length and MAY be any 8-byte binary value"), §3.2.3.
#[derive(Clone)]
pub(crate) struct Puk {
    reference: [u8; PUK_LEN],
    pub(crate) retries: u8,
}

impl Puk {
    #[allow(clippy::trivially_copy_pass_by_ref)] // by reference: no copy of a secret
    pub(crate) const fn new(puk: &[u8; PUK_LEN], retries: u8) -> Result<Self, PukConfigError> {
        if retries == 0 || retries > MAX_PUK_RETRIES {
            return Err(PukConfigError::Retries(retries));
        }
        Ok(Self {
            reference: *puk,
            retries,
        })
    }

    pub(crate) const fn reference(&self) -> &[u8; PUK_LEN] {
        &self.reference
    }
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

    /// The PIN without its padding.
    pub(crate) fn digits(&self) -> &[u8] {
        let len = self
            .reference
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        &self.reference[..len]
    }
}

/// Compares all eight bytes whatever the first difference is. Best effort, as [`crate::wipe::wipe`] is:
/// `black_box` is a hint.
#[allow(clippy::trivially_copy_pass_by_ref)] // by reference: no copy of a secret
fn matches(reference: &[u8; PIN_MAX_LEN], presented: &[u8]) -> bool {
    let difference = reference
        .iter()
        .zip(presented)
        .fold(0, |acc, (a, b)| acc | (a ^ b));
    presented.len() == PIN_MAX_LEN && core::hint::black_box(difference) == 0
}

/// Whether `data` is a PIN as presented to the card: eight bytes, six to eight digits, then `FF` to the end.
///
/// SP 800-73-5 Part 2 §2.4.3.
fn is_presented_form(data: &[u8]) -> bool {
    // No copy of the PIN is made.
    let digits = data.iter().take_while(|b| b.is_ascii_digit()).count();
    data.len() == PIN_MAX_LEN
        && digits >= PIN_MIN_LEN
        && data.iter().skip(digits).all(|&b| b == PIN_PAD_BYTE)
}

/// The data field of CHANGE REFERENCE DATA and RESET RETRY COUNTER, two values of eight bytes with nothing
/// between them, or `None` if it is not 16 bytes.
///
/// SP 800-73-5 Part 2 §3.2.2, §3.2.3 (Lc `10`).
fn two_values(data: &[u8]) -> Option<(&[u8; PIN_MAX_LEN], &[u8; PIN_MAX_LEN])> {
    let (first, rest) = data.split_first_chunk()?;
    Some((first, rest.try_into().ok()?))
}

/// That the two bytes of a status word fit `out`. The reference data is not in the state that
/// [`PivApplet::process`] puts back, so this is asked before anything changes.
fn room_for_status(out: &[u8]) -> Result<(), Error> {
    if out.len() < 2 {
        return Err(Error::BufferTooSmall {
            needed: 2,
            available: out.len(),
        });
    }
    Ok(())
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
        // Part 2 §3.2.1: without the Discovery Object `80` is the only key reference that can be verified, and
        // the policy of this applet's Discovery Object (bits 6, 5 and 4 zero) adds none. Any other gets
        // `6A 88`. An applet configured with no PIN has no reference data for `80` either.
        let Some(pin) = self.pin.as_ref().filter(|_| cmd.p2 == AuthRef::PIN.value()) else {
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
        if matches(&pin.reference, cmd.data) {
            let retries = pin.retries;
            self.set_pin_verified(true);
            self.state.fresh = Some(self.state.channel);
            self.state.retries_left = retries;
            return refuse(StatusWord::SUCCESS, out);
        }
        self.set_pin_verified(false);
        self.state.retries_left -= 1;
        refuse(retries_word(self.state.retries_left), out)
    }

    /// CHANGE REFERENCE DATA of the PIN (`80`) or the PUK (`81`), SP 800-73-5 Part 2 §3.2.2. The current value
    /// in the data field is the authentication: no earlier VERIFY is asked for.
    pub(crate) fn change_reference_data(
        &mut self,
        cmd: &Command<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        room_for_status(out)?;
        if !self.state.context().selected {
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        if cmd.p1 != header::CHANGE_P1 {
            // Not in the table of §3.2.2; Part 1 Table 7.
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let not_found = StatusWord(PivStatus::REFERENCED_DATA_NOT_FOUND.0);
        // The Global PIN, `00`, is not built.
        let is_pin = cmd.p2 == AuthRef::PIN.value();
        let (held, left) = if is_pin {
            let held = self.pin.as_mut();
            (
                held.map(|p| (&mut p.reference, p.retries)),
                &mut self.state.retries_left,
            )
        } else if cmd.p2 == AuthRef::PUK.value() {
            let held = self.puk.as_mut();
            (
                held.map(|p| (&mut p.reference, p.retries)),
                &mut self.state.puk_retries_left,
            )
        } else {
            return refuse(not_found, out);
        };
        let Some((reference, retries)) = held else {
            return refuse(not_found, out);
        };
        if *left == 0 {
            // §3.2.2: blocked; the reference data is not changed.
            return refuse(StatusWord(PivStatus::AUTHENTICATION_METHOD_BLOCKED.0), out);
        }
        // §2.4.3 gives the PIN a format and the PUK only a length. A value out of format is `6A 80` with
        // nothing compared (§3.2.2, footnote 10), whichever of the two it is.
        let well_formed = |value: &[u8]| !is_pin || is_presented_form(value);
        let Some((current, new)) =
            two_values(cmd.data).filter(|(a, b)| well_formed(*a) && well_formed(*b))
        else {
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        };
        if !matches(reference, current) {
            *left -= 1;
            let status = retries_word(*left);
            if is_pin {
                self.set_pin_verified(false);
            }
            return refuse(status, out);
        }
        // The old value is overwritten where it lies.
        reference.copy_from_slice(new);
        *left = retries;
        // The status of `81` is not held: no rule of this card asks for it.
        if is_pin {
            self.set_pin_verified(true);
        }
        refuse(StatusWord::SUCCESS, out)
    }

    /// RESET RETRY COUNTER, SP 800-73-5 Part 2 §3.2.3: with the PUK, a new PIN and a full PIN retry counter.
    /// The security status of the PIN is left as it is when this succeeds.
    pub(crate) fn reset_retry_counter(
        &mut self,
        cmd: &Command<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        room_for_status(out)?;
        if !self.state.context().selected {
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        if cmd.p1 != header::CHANGE_P1 {
            // Not in the table of §3.2.3; Part 1 Table 7.
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let not_found = StatusWord(PivStatus::REFERENCED_DATA_NOT_FOUND.0);
        let Some(pin) = self
            .pin
            .as_mut()
            .filter(|_| cmd.p2 == header::RESET_RETRY_P2)
        else {
            return refuse(not_found, out);
        };
        let Some(puk) = self.puk.as_ref() else {
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        };
        if self.state.puk_retries_left == 0 {
            return refuse(StatusWord(PivStatus::AUTHENTICATION_METHOD_BLOCKED.0), out);
        }
        // §3.2.3: a new PIN out of format is `6A 80`; with a wrong PUK as well `63 CX` is allowed too, and
        // this is not it, so the PUK is not compared (footnote 12).
        let Some((presented, new)) =
            two_values(cmd.data).filter(|(_, new)| is_presented_form(*new))
        else {
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        };
        if !matches(&puk.reference, presented) {
            self.state.puk_retries_left -= 1;
            let status = retries_word(self.state.puk_retries_left);
            self.set_pin_verified(false);
            return refuse(status, out);
        }
        pin.reference.copy_from_slice(new);
        self.state.retries_left = pin.retries;
        // §3.2.3 leaves this to the card (MAY).
        self.state.puk_retries_left = puk.retries;
        refuse(StatusWord::SUCCESS, out)
    }
}

/// `63 CX` for `left` further retries. SP 800-73-5 Part 1 §5.6, Table 7.
fn retries_word(left: u8) -> StatusWord {
    StatusWord(PivStatus::retries_left_word(left).0)
}
